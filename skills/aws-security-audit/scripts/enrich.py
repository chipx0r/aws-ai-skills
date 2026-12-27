#!/usr/bin/env python3
"""enrich.py — amplía los informes de aws-security-audit con explicación y recomendaciones.

Uso:
  python3 -I enrich.py INFORME.md [...]                 # reescribe en el sitio
  python3 -I enrich.py --out-dir DIR INFORME.md [...]   # escribe copias ampliadas en DIR

Trabaja solo sobre el markdown que genera analyze.py (y sobre el RESUMEN-*.md consolidado
de varias cuentas que genera summarize.py):
no llama a AWS ni necesita los datos crudos. Para cada tipo de hallazgo presente añade
qué significa, por qué es un riesgo, qué hacer, cómo verificarlo (comandos de solo
lectura) y referencias. Los comandos de remediación son ejemplos para el dueño de la
cuenta: esta auditoría no los ejecuta.

Secciones que añade a un informe de cuenta:
  "Plan de acción priorizado"  (tras el resumen ejecutivo)
  "C. Explicación de hallazgos y recomendaciones"  (antes de "Información")
  "D. Cómo cerrar las brechas de cobertura"  (al final)
Al RESUMEN consolidado: "Recomendaciones generales (programa multi-cuenta)".
Idempotente: un informe ya ampliado no se vuelve a ampliar.
"""
import glob
import os
import re
import sys

MARK = "<!-- ampliado: enrich.py -->"
SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
PLAZO = {
    "High": "Inmediato: ≤ 7 días (≤ 48 h si el recurso es productivo o expone datos)",
    "Medium": "≤ 30 días",
    "Low": "≤ 90 días o en el siguiente ciclo de hardening",
    "Info": "Validar en el siguiente ciclo de revisión",
}

# Puertos: qué servicio es y por qué no debe estar abierto a Internet.
PUERTOS = {
    "SSH": "administración remota de Linux; objetivo constante de fuerza bruta y relleno de credenciales.",
    "RDP": "escritorio remoto de Windows; vector habitual de ransomware (fuerza bruta y vulnerabilidades como BlueKeep).",
    "Telnet": "administración sin cifrar; credenciales y sesión viajan en texto claro.",
    "FTP": "transferencia de archivos sin cifrar; credenciales en texto claro y a menudo acceso anónimo.",
    "SMB": "compartición de archivos Windows; explotado por gusanos y ransomware (p. ej. EternalBlue/WannaCry).",
    "MS-RPC": "RPC de Windows; permite enumeración y explotación de servicios internos.",
    "NetBIOS": "servicios de nombres/sesión de Windows; filtra información y facilita movimiento lateral.",
    "MySQL": "base de datos; exponerla permite fuerza bruta y explotación directa del motor.",
    "PostgreSQL": "base de datos; exponerla permite fuerza bruta y explotación directa del motor.",
    "SQL Server": "base de datos; exponerla permite fuerza bruta (cuenta sa) y explotación directa.",
    "Oracle": "listener de base de datos Oracle; exponerlo permite enumeración y ataques al listener.",
    "MongoDB": "base de datos NoSQL; instancias expuestas sin autenticación son secuestradas con frecuencia (borrado y extorsión).",
    "Redis": "almacén en memoria sin autenticación por defecto; permite leer datos y, en muchos casos, ejecutar código.",
    "Memcached": "caché sin autenticación; filtra datos y se abusa para ataques DDoS por amplificación.",
    "Elasticsearch": "motor de búsqueda; índices expuestos son una causa frecuente de fugas masivas de datos.",
    "Kibana": "consola de Elasticsearch; da acceso a los datos indexados.",
    "Docker API": "API de Docker sin TLS; equivale a control total del host (crear contenedores privilegiados).",
    "etcd": "almacén de configuración de Kubernetes; contiene secretos del clúster.",
    "Kubelet": "agente de Kubernetes; puede permitir ejecutar comandos en los pods.",
    "Jupyter": "cuadernos interactivos; suelen permitir ejecutar código en el servidor.",
    "HTTP-alt": "puerto HTTP alternativo; suele alojar consolas de administración o aplicaciones de desarrollo.",
    "YARN RM": "gestor de recursos Hadoop; la API REST sin autenticación permite ejecutar trabajos (criptominería).",
    "WebHDFS": "acceso HTTP a HDFS; puede exponer los datos del clúster.",
    "Spark UI": "interfaz de Spark; expone configuración y, a veces, credenciales.",
    "Spark History": "historial de Spark; expone configuración y datos de los trabajos.",
    "Admin/Prometheus": "métricas/administración; expone topología interna y a veces endpoints de control.",
    "Grafana/dev": "Grafana o servidor de desarrollo; consolas con credenciales por defecto y datos internos.",
    "dev": "servidor de desarrollo; suele carecer de autenticación y de endurecimiento.",
}

SG_VERIF = (
    "aws ec2 describe-security-groups --region {r} --group-ids {sg} \\\n"
    "  --query 'SecurityGroups[].IpPermissions'\n"
    "aws ec2 describe-network-interfaces --region {r} --filters Name=group-id,Values={sg} \\\n"
    "  --query 'NetworkInterfaces[].[NetworkInterfaceId,Description,Association.PublicIp]' --output table")
SG_PASOS_COMUNES = [
    "Antes de cerrar, identificar quién usa la regla (VPC Flow Logs del ENI, dueño de la aplicación) para no cortar un servicio legítimo.",
    "Sustituir `0.0.0.0/0` / `::/0` por rangos corporativos concretos (VPN, oficinas) o por referencias a otro security group.",
    "Administración remota (SSH/RDP): usar AWS Systems Manager Session Manager o EC2 Instance Connect Endpoint, sin puertos abiertos.",
    "Bases de datos y cachés: subred privada, `PubliclyAccessible=false` en RDS y acceso solo desde el security group de la aplicación.",
    "Si el SG no está asociado a ningún recurso (severidad Low), eliminarlo o vaciar sus reglas: evita que se reutilice por error.",
]
SG_ESCALA = ("Política de AWS Firewall Manager para auditar/corregir security groups en todas las cuentas, "
             "o reglas de AWS Config (`restricted-ssh`, `restricted-common-ports`, "
             "`vpc-sg-open-only-to-authorized-ports`) desplegadas por Control Tower/StackSets; "
             "revisión obligatoria de reglas `0.0.0.0/0` en el pipeline de IaC.")

CATALOGO = [
    dict(id="root_mfa", match=r"^La cuenta root no tiene MFA",
         nombre="Cuenta root sin MFA",
         accion="Activar MFA en root o eliminar sus credenciales con la gestión centralizada de root",
         que="El usuario root de la cuenta AWS no tiene un segundo factor de autenticación. Root tiene acceso "
             "ilimitado a todos los servicios y no puede ser restringido por políticas IAM (solo por SCP).",
         riesgo="Quien obtenga la contraseña de root (phishing, reutilización, filtración del correo asociado) "
                "controla la cuenta por completo: puede borrar recursos y copias, desactivar el registro, "
                "cambiar la facturación o cerrar la cuenta. Es uno de los controles base de cualquier marco (CIS, FSBP).",
         pasos=["Opción preferente en Organizations: habilitar en IAM la gestión centralizada del acceso root "
                "(*Root access management*) desde la cuenta de gestión y eliminar las credenciales root de las cuentas miembro.",
                "Si root debe conservar credenciales: activar MFA resistente a phishing (llave FIDO2/passkey o token físico), "
                "custodiar la contraseña en bóveda y registrar quién puede usarla.",
                "No crear access keys de root y alertar sobre cualquier inicio de sesión de root (EventBridge sobre CloudTrail `ConsoleLogin` con `userIdentity.type = Root`)."],
         verificar="aws iam get-account-summary --query 'SummaryMap.AccountMFAEnabled'\n"
                   "# desde la cuenta de gestión de Organizations:\n"
                   "aws iam list-organizations-features",
         nota="Posible falso positivo a confirmar: si la cuenta es miembro de Organizations con la gestión "
              "centralizada de root activa y sus credenciales root fueron eliminadas, `AccountMFAEnabled` también vale 0. "
              "Confirmarlo desde la cuenta de gestión antes de tratarlo como hallazgo.",
         refs="AWS FSBP IAM.9 · CIS AWS Foundations Benchmark 1.5",
         escala="Activar la gestión centralizada de root en la cuenta de gestión y eliminar las credenciales root de "
                "todas las cuentas miembro (una sola acción cubre todas las cuentas); para la cuenta de gestión, MFA físico."),
    dict(id="root_keys", match=r"^La cuenta root tiene (activas )?access keys|^La cuenta root tiene access keys",
         nombre="Cuenta root con access keys",
         accion="Eliminar las access keys de root",
         que="Existen claves de acceso programático para el usuario root.",
         riesgo="Una clave de root filtrada (repositorio, equipo, CI) da control total y sin MFA sobre la cuenta.",
         pasos=["Identificar dónde se usan (CloudTrail, `aws iam get-access-key-last-used`) y sustituirlas por roles IAM.",
                "Desactivar y luego eliminar las claves de root."],
         verificar="aws iam get-account-summary --query 'SummaryMap.AccountAccessKeysPresent'",
         refs="AWS FSBP IAM.4 · CIS AWS Foundations Benchmark 1.4",
         escala="SCP que deniegue acciones del principal root en cuentas miembro y gestión centralizada de root."),
    dict(id="root_used", match=r"^Root usado",
         nombre="Uso reciente de root",
         accion="Revisar por qué se usó root y eliminar esa necesidad",
         que="El usuario root se ha usado en los últimos 30 días.",
         riesgo="Root solo debería usarse para las pocas tareas que lo exigen; el uso rutinario aumenta la exposición de la credencial más poderosa.",
         pasos=["Revisar en CloudTrail quién, desde dónde y para qué se usó root.",
                "Crear roles/permission sets para esas tareas y alertar sobre cualquier uso futuro de root."],
         verificar="# CloudTrail: eventos con userIdentity.type = Root\n"
                   "aws cloudtrail lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=root --max-results 20",
         refs="CIS AWS Foundations Benchmark 1.7",
         escala="Alerta centralizada de uso de root en la cuenta de seguridad/auditoría."),
    dict(id="user_nomfa", match=r"^Usuario con acceso a consola sin MFA",
         nombre="Usuarios IAM de consola sin MFA",
         accion="Exigir MFA o migrar los usuarios a IAM Identity Center",
         que="Usuarios IAM con contraseña de consola y sin MFA.",
         riesgo="Una contraseña robada o adivinada basta para entrar a la consola con los permisos del usuario.",
         pasos=["Migrar el acceso humano a IAM Identity Center (SSO corporativo con MFA).",
                "Mientras tanto, exigir MFA (política con condición `aws:MultiFactorAuthPresent`) y deshabilitar usuarios sin uso."],
         verificar="aws iam generate-credential-report && aws iam get-credential-report",
         refs="AWS FSBP IAM.5 · CIS AWS Foundations Benchmark 1.10",
         escala="Prohibir usuarios IAM de consola por SCP/proceso; acceso humano solo por Identity Center."),
    dict(id="key_old", match=r"^Access key activa con más de 90 días",
         nombre="Access keys con más de 90 días",
         accion="Rotar o eliminar las access keys antiguas",
         que="Claves de acceso de larga duración que no se han rotado en más de 90 días.",
         riesgo="Cuanto más vive una clave, mayor la probabilidad de que esté copiada en sitios no controlados.",
         pasos=["Sustituir por roles (instance profile, IRSA, OIDC en CI) cuando sea posible.",
                "Si debe existir, rotarla (crear nueva, desplegar, desactivar la vieja, eliminar)."],
         verificar="aws iam list-access-keys --user-name <usuario>",
         refs="AWS FSBP IAM.3 · CIS AWS Foundations Benchmark 1.14",
         escala="Regla de AWS Config `access-keys-rotated` en todas las cuentas."),
    dict(id="cred_unused", match=r"sin uso en 90\+ días|inactivo 90\+ días",
         nombre="Credenciales sin uso",
         accion="Desactivar las credenciales sin uso",
         que="Usuarios o claves que no se han usado en 90 días o más.",
         riesgo="Las credenciales olvidadas no se vigilan y son una puerta de entrada que nadie echaría de menos.",
         pasos=["Desactivar y, tras un periodo de gracia, eliminar."],
         verificar="aws iam generate-credential-report && aws iam get-credential-report",
         refs="AWS FSBP IAM.8 / IAM.22 · CIS AWS Foundations Benchmark 1.12",
         escala="Regla de AWS Config `iam-user-unused-credentials-check`."),
    dict(id="pwd_none", match=r"^No hay política de contraseñas IAM",
         nombre="Sin política de contraseñas IAM",
         accion="Definir política de contraseñas (≥ 14 caracteres, sin reutilización)",
         que="La cuenta no tiene política de contraseñas para usuarios IAM.",
         riesgo="Los usuarios IAM pueden usar contraseñas débiles.",
         pasos=["Configurar longitud mínima 14, prevención de reutilización (24) y, si aplica, caducidad.",
                "Mejor aún: no usar usuarios IAM para personas (Identity Center)."],
         verificar="aws iam get-account-password-policy",
         refs="AWS FSBP IAM.7 / IAM.15 / IAM.16 · CIS AWS Foundations Benchmark 1.8–1.9",
         escala="Desplegar la política por StackSets en todas las cuentas."),
    dict(id="pwd_short", match=r"longitud mínima < 14",
         nombre="Política de contraseñas débil",
         accion="Subir la longitud mínima de contraseña a 14",
         que="La política de contraseñas permite menos de 14 caracteres.",
         riesgo="Contraseñas más cortas son más fáciles de adivinar o romper.",
         pasos=["Ajustar `MinimumPasswordLength` a 14 o más y `PasswordReusePrevention` a 24."],
         verificar="aws iam get-account-password-policy",
         refs="AWS FSBP IAM.15 · CIS AWS Foundations Benchmark 1.8",
         escala="Desplegar la política por StackSets en todas las cuentas."),
    dict(id="sg_all", match=r"^Security group permite TODO el tráfico",
         nombre="Security group que permite todo el tráfico desde Internet",
         accion="Eliminar las reglas de entrada «todo el tráfico» desde 0.0.0.0/0 y vaciar los SG «default»",
         que="Un security group (firewall con estado de cada interfaz de red) tiene una regla de entrada con "
             "protocolo «todos» (-1) y origen `0.0.0.0/0` o `::/0`: acepta conexiones de cualquier dirección "
             "de Internet a cualquier puerto.",
         riesgo="Todo servicio que escuche en los recursos asociados (incluidos los que nadie sabía que estaban "
                "activos) queda alcanzable desde Internet. Es el caso más grave de exposición de red. Si el grupo se "
                "llama «default», cualquier recurso creado sin SG explícito lo hereda.",
         pasos=["Retirar la regla «All traffic» desde Internet y abrir solo los puertos imprescindibles a orígenes concretos.",
                "En los SG «default»: eliminar todas sus reglas de entrada y salida y no asociarlos a recursos."] + SG_PASOS_COMUNES[:1],
         remediar="aws ec2 revoke-security-group-ingress --region {r} --group-id {sg} \\\n"
                  "  --ip-permissions 'IpProtocol=-1,IpRanges=[{{CidrIp=0.0.0.0/0}}]'",
         verificar=SG_VERIF,
         nota="La exposición real depende además de que el recurso tenga IP pública o esté tras un balanceador/NAT "
              "público; esta auditoría revisa reglas y asociación a ENI, no la tabla de rutas.",
         refs="AWS FSBP EC2.2 (SG default), EC2.18, EC2.19 · CIS AWS Foundations Benchmark 5.2–5.4",
         escala=SG_ESCALA),
    dict(id="sg_ports", match=r"^Security group expone a Internet:",
         nombre="Security groups que exponen puertos sensibles a Internet",
         accion="Restringir el origen de los puertos de administración, bases de datos y consolas",
         que="Uno o más security groups permiten conexiones desde cualquier dirección de Internet "
             "(`0.0.0.0/0` o `::/0`) a puertos de administración remota, bases de datos u otras consolas.",
         riesgo="Estos puertos se escanean de forma continua y automatizada en todo el rango de IPs de AWS: "
                "un servicio expuesto recibe intentos de acceso en minutos. Los servicios detectados en esta cuenta:",
         puertos=True,
         pasos=SG_PASOS_COMUNES,
         remediar="aws ec2 revoke-security-group-ingress --region {r} --group-id {sg} \\\n"
                  "  --ip-permissions 'IpProtocol=tcp,FromPort={p},ToPort={p},IpRanges=[{{CidrIp=0.0.0.0/0}}]'",
         verificar=SG_VERIF,
         nota="La exposición real depende además de que el recurso tenga IP pública o esté tras un balanceador/NAT "
              "público; esta auditoría revisa reglas y asociación a ENI, no la tabla de rutas.",
         refs="AWS FSBP EC2.13 (SSH), EC2.14 (RDP), EC2.18, EC2.19 · CIS AWS Foundations Benchmark 5.2–5.3",
         escala=SG_ESCALA),
    dict(id="sg_range", match=r"rango amplio de puertos",
         nombre="Security group con rango amplio de puertos abierto a Internet",
         accion="Sustituir el rango por los puertos concretos que necesita el servicio",
         que="Una regla abre a Internet un rango de 100 o más puertos.",
         riesgo="Expone cualquier servicio que escuche en ese rango, incluidos servicios no previstos.",
         pasos=["Reducir a los puertos concretos y a orígenes conocidos."] + SG_PASOS_COMUNES[:1],
         verificar=SG_VERIF,
         refs="AWS FSBP EC2.18",
         escala=SG_ESCALA),
    dict(id="imds_prof", match=r"IMDSv1 habilitado e instance profile",
         nombre="EC2 con IMDSv1 y rol IAM asociado",
         accion="Exigir IMDSv2 (http-tokens=required) en las instancias con rol",
         que="La instancia acepta IMDSv1, la versión del servicio de metadatos que responde a cualquier petición "
             "HTTP GET sin token de sesión, y además tiene un instance profile (rol IAM).",
         riesgo="Una vulnerabilidad SSRF o un proxy mal configurado en la aplicación permite pedir "
                "`http://169.254.169.254/latest/meta-data/iam/security-credentials/…` y robar las credenciales "
                "temporales del rol (caso Capital One, 2019). IMDSv2 bloquea ese patrón al exigir un token obtenido con PUT.",
         pasos=["Comprobar compatibilidad (SDK/CLI recientes); la métrica de CloudWatch `MetadataNoToken` muestra si algo sigue usando IMDSv1.",
                "Cambiar la instancia a IMDSv2 obligatorio y fijar el valor por defecto de la cuenta/región para instancias nuevas.",
                "Revisar que el rol asociado tenga solo los permisos necesarios."],
         remediar="aws ec2 modify-instance-metadata-options --region {r} --instance-id {i} \\\n"
                  "  --http-tokens required --http-endpoint enabled\n"
                  "aws ec2 modify-instance-metadata-defaults --region {r} --http-tokens required",
         verificar="aws ec2 describe-instances --region {r} --filters Name=metadata-options.http-tokens,Values=optional \\\n"
                   "  --query 'Reservations[].Instances[].[InstanceId,IamInstanceProfile.Arn]' --output table",
         refs="AWS FSBP EC2.8 · CIS AWS Foundations Benchmark 5.6",
         escala="Fijar el valor por defecto de IMDSv2 por región en todas las cuentas y una SCP que exija "
                "`ec2:MetadataHttpTokens = required` en `ec2:RunInstances`."),
    dict(id="imds_noprof", match=r"IMDSv1 habilitado \(sin instance profile\)",
         nombre="EC2 con IMDSv1 (sin rol IAM)",
         accion="Exigir IMDSv2 en las instancias restantes",
         que="La instancia acepta IMDSv1 pero no tiene rol IAM asociado.",
         riesgo="Hoy no hay credenciales que robar por metadatos, pero sí información de la instancia; "
                "si en el futuro se le asigna un rol, el riesgo pasa a ser alto.",
         pasos=["Cambiar a IMDSv2 obligatorio (mismo procedimiento que con rol)."],
         remediar="aws ec2 modify-instance-metadata-options --region {r} --instance-id {i} --http-tokens required --http-endpoint enabled",
         verificar="aws ec2 describe-instances --region {r} --filters Name=metadata-options.http-tokens,Values=optional \\\n"
                   "  --query 'Reservations[].Instances[].InstanceId'",
         refs="AWS FSBP EC2.8",
         escala="Valor por defecto IMDSv2 por región y SCP sobre `ec2:MetadataHttpTokens`."),
    dict(id="ct_none", match=r"^No hay un trail multi-región",
         nombre="Sin trail multi-región de CloudTrail",
         accion="Crear (o confirmar) un trail multi-región que registre",
         que="No hay un trail de CloudTrail multi-región activo.",
         riesgo="Sin registro de llamadas a la API no se puede investigar un incidente ni detectar actividad maliciosa "
                "(los 90 días del historial de eventos no cubren eventos de datos ni todas las regiones con retención).",
         pasos=["Crear un trail multi-región (idealmente de organización) hacia un bucket en una cuenta de log archive, con validación de integridad y KMS."],
         verificar="aws cloudtrail describe-trails --include-shadow-trails\naws cloudtrail get-trail-status --name <trail>",
         refs="AWS FSBP CloudTrail.1 · CIS AWS Foundations Benchmark 3.1",
         escala="Trail de organización gestionado por Control Tower."),
    dict(id="ct_unknown", match=r"^No se pudo verificar si el trail",
         nombre="Estado del trail de CloudTrail no verificable",
         accion="Confirmar desde la cuenta dueña que el trail de organización registra",
         que="La cuenta tiene configurado un trail multi-región, pero la identidad de auditoría no pudo consultar si "
             "está registrando (`GetTrailStatus` denegado).",
         riesgo="No es un hallazgo de riesgo por sí mismo: es una comprobación incompleta. Si el trail estuviera "
                "detenido no habría registro de auditoría.",
         pasos=["Consultar el estado del trail desde la cuenta que lo administra (en Control Tower, la cuenta de gestión).",
                "Confirmar que el bucket de destino recibe logs recientes en la cuenta de log archive."],
         verificar="aws cloudtrail get-trail-status --name <ARN del trail>",
         refs="AWS FSBP CloudTrail.1 · CIS AWS Foundations Benchmark 3.1",
         escala="Una sola verificación en la cuenta de gestión cubre todas las cuentas que comparten el trail de organización."),
    dict(id="ct_valid", match=r"sin validación de integridad",
         nombre="Trail sin validación de integridad",
         accion="Activar la validación de integridad de logs",
         que="El trail no genera archivos de resumen (digest) firmados.",
         riesgo="No se podría demostrar que los logs no fueron alterados o borrados, lo que debilita la cadena de custodia.",
         pasos=["Activar `--enable-log-file-validation` en el trail."],
         verificar="aws cloudtrail describe-trails --query 'trailList[].[Name,LogFileValidationEnabled]'",
         refs="AWS FSBP CloudTrail.4 · CIS AWS Foundations Benchmark 3.2",
         escala="Configurarlo en el trail de organización."),
    dict(id="ct_kms", match=r"^Trail sin cifrado KMS",
         nombre="Trail sin cifrado KMS",
         accion="Cifrar el trail con una clave KMS",
         que="Los logs se cifran solo con la clave administrada por S3.",
         riesgo="Con KMS se controla y audita quién puede leer los logs, separándolo del acceso al bucket.",
         pasos=["Configurar una CMK de KMS con política restringida en el trail."],
         verificar="aws cloudtrail describe-trails --query 'trailList[].[Name,KmsKeyId]'",
         refs="AWS FSBP CloudTrail.2",
         escala="Configurarlo en el trail de organización."),
    dict(id="s3_acct", match=r"^S3 Block Public Access a nivel cuenta",
         nombre="S3 Block Public Access incompleto en la cuenta",
         accion="Activar los cuatro ajustes de Block Public Access a nivel cuenta",
         que="Block Public Access a nivel de cuenta no tiene sus cuatro opciones activas.",
         riesgo="Un error en una política o ACL de un bucket puede hacerlo público.",
         pasos=["Activar los cuatro ajustes en la cuenta (salvo buckets que deban ser públicos y estén documentados)."],
         verificar="aws s3control get-public-access-block --account-id <cuenta>",
         refs="AWS FSBP S3.1",
         escala="SCP que impida desactivar Block Public Access y despliegue por StackSets."),
    dict(id="s3_public", match=r"^Bucket S3 público por política",
         nombre="Bucket S3 público",
         accion="Retirar el acceso público del bucket",
         que="La política del bucket lo hace público.",
         riesgo="Cualquier persona en Internet puede leer (o escribir) su contenido.",
         pasos=["Confirmar con el dueño si debe ser público; si no, corregir la política y activar Block Public Access.",
                "Para contenido web, servirlo por CloudFront con OAC en lugar de bucket público."],
         verificar="aws s3api get-bucket-policy-status --bucket <bucket>",
         refs="AWS FSBP S3.2 / S3.3",
         escala="Block Public Access a nivel cuenta en todas las cuentas."),
    dict(id="s3_bpa", match=r"^Bucket sin Block Public Access completo",
         nombre="Bucket sin Block Public Access",
         accion="Activar Block Public Access en el bucket o en la cuenta",
         que="El bucket no tiene Block Public Access completo y la cuenta tampoco lo impone.",
         riesgo="No hay salvaguarda frente a una política o ACL pública accidental.",
         pasos=["Activar Block Public Access (preferiblemente a nivel cuenta)."],
         verificar="aws s3api get-public-access-block --bucket <bucket>",
         refs="AWS FSBP S3.8",
         escala="Block Public Access a nivel cuenta en todas las cuentas."),
    dict(id="aa_off", match=r"^IAM Access Analyzer no habilitado",
         nombre="IAM Access Analyzer no habilitado",
         accion="Habilitar Access Analyzer de acceso externo (analizador de organización desde la cuenta delegada)",
         que="No hay un analizador de IAM Access Analyzer en las regiones revisadas. Access Analyzer detecta "
             "recursos (buckets S3, roles, claves KMS, colas, snapshots…) compartidos con cuentas externas o con Internet.",
         riesgo="Un recurso compartido por error con terceros pasaría desapercibido.",
         pasos=["Crear un analizador de tipo ORGANIZATION en la cuenta de administración delegada (cubre todas las cuentas miembro), "
                "o uno de tipo ACCOUNT por región en uso.",
                "El análisis de acceso externo no tiene costo; el de acceso no usado sí se cobra.",
                "Revisar y archivar o corregir los hallazgos iniciales."],
         remediar="aws accessanalyzer create-analyzer --region {r} --analyzer-name external-access --type ACCOUNT",
         verificar="aws accessanalyzer list-analyzers --region {r}",
         nota="Si ya existe un analizador de organización en una cuenta de administración delegada, no aparece "
              "al consultar desde la cuenta miembro: confirmarlo allí antes de crear uno nuevo.",
         refs="AWS FSBP IAM.28 · CIS AWS Foundations Benchmark 1.20",
         escala="Delegar la administración de Access Analyzer a la cuenta de seguridad y crear un analizador ORGANIZATION por región."),
    dict(id="sh_off", match=r"^Security Hub no habilitado",
         nombre="Security Hub no habilitado",
         accion="Habilitar Security Hub con el estándar AWS FSBP",
         que="Security Hub no está activo en las regiones indicadas.",
         riesgo="Sin evaluación continua de controles (FSBP/CIS), las desviaciones de configuración no se detectan.",
         pasos=["Habilitar Security Hub con administración delegada y configuración central para toda la organización."],
         verificar="aws securityhub describe-hub --region <región>",
         refs="AWS FSBP · CIS AWS Foundations Benchmark",
         escala="Configuración central de Security Hub desde la cuenta de seguridad."),
    dict(id="gd_off", match=r"^GuardDuty no habilitado",
         nombre="GuardDuty no habilitado",
         accion="Habilitar GuardDuty en todas las regiones",
         que="GuardDuty no está activo en las regiones indicadas.",
         riesgo="No hay detección de amenazas (credenciales robadas, criptominería, comunicación con C2).",
         pasos=["Habilitar GuardDuty con administración delegada y auto-enable para cuentas nuevas."],
         verificar="aws guardduty list-detectors --region <región>",
         refs="AWS FSBP GuardDuty.1",
         escala="Administración delegada de GuardDuty con auto-enable en la organización."),
    dict(id="budgets", match=r"^No hay AWS Budgets",
         nombre="Sin presupuestos (AWS Budgets)",
         accion="Definir presupuestos con alertas",
         que="No hay presupuestos configurados.",
         riesgo="Un abuso de la cuenta (p. ej. criptominería con credenciales robadas) se detectaría tarde, por la factura.",
         pasos=["Crear presupuestos mensuales con alertas por correo/SNS al dueño y a seguridad."],
         verificar="aws budgets describe-budgets --account-id <cuenta>",
         refs="Buenas prácticas AWS Well-Architected (optimización de costos)",
         escala="Presupuestos por cuenta desplegados desde la cuenta de gestión."),
    dict(id="anomaly", match=r"^Cost Anomaly Detection sin monitores",
         nombre="Sin detección de anomalías de costo",
         accion="Crear monitores de Cost Anomaly Detection",
         que="No hay monitores de anomalías de costo.",
         riesgo="Picos de gasto anómalos (abuso, errores) no generarían alerta.",
         pasos=["Crear un monitor por servicio/cuenta con suscripción de alertas."],
         verificar="aws ce get-anomaly-monitors",
         refs="Buenas prácticas AWS Well-Architected",
         escala="Monitores de anomalías a nivel de organización en la cuenta de gestión."),
    dict(id="ta_support", match=r"^Trusted Advisor \(checks",
         nombre="Trusted Advisor limitado por plan de soporte",
         accion="Evaluar si se necesita el plan de soporte Business",
         que="Los checks de seguridad completos de Trusted Advisor requieren plan Business o superior.",
         riesgo="Informativo; Security Hub cubre la mayoría de estos controles.",
         pasos=["Decidir según el contrato de soporte; no es imprescindible si Security Hub está activo."],
         verificar="aws trustedadvisor list-recommendations --pillar security --region us-east-1",
         refs="AWS Trusted Advisor",
         escala="—"),
    dict(id="org_mgmt", match=r"management account de AWS Organizations",
         nombre="Cuenta de gestión de Organizations",
         accion="Minimizar cargas de trabajo en la cuenta de gestión",
         que="La cuenta auditada es la cuenta de gestión de AWS Organizations.",
         riesgo="Las SCP no se aplican a la cuenta de gestión; cualquier compromiso afecta a toda la organización.",
         pasos=["No ejecutar cargas de trabajo en ella y delegar la administración de servicios de seguridad."],
         verificar="aws organizations describe-organization",
         refs="Buenas prácticas AWS Organizations",
         escala="—"),
]
SECCION_GENERICA = {
    "A1": ("Control de Security Hub", "Revisar el control en Security Hub y aplicar su remediación documentada."),
    "A2": ("Amenaza detectada por GuardDuty", "Investigar en GuardDuty; aislar el recurso y rotar credenciales si se confirma."),
    "A3": ("Acceso externo detectado por IAM Access Analyzer", "Confirmar si el acceso es intencional; si no, corregir la política del recurso."),
    "A5": ("Check de Trusted Advisor", "Ver el detalle del check en Trusted Advisor."),
}

# Brechas: permiso que falta por comprobación.
PERMISOS = {
    "securityhub": "securityhub:DescribeHub, GetEnabledStandards, GetFindings",
    "guardduty": "guardduty:ListDetectors, ListFindings, GetFindings",
    "accessanalyzer": "access-analyzer:ListAnalyzers, ListFindings / ListFindingsV2",
    "credreport": "iam:GenerateCredentialReport, iam:GetCredentialReport",
    "trustedadvisor": "trustedadvisor:ListRecommendations (y plan de soporte Business o superior)",
    "organizations": "organizations:DescribeOrganization",
    "cloudtrail": "cloudtrail:GetTrailStatus (en un trail de organización, consultar desde la cuenta de gestión)",
    "s3account": "s3:GetAccountPublicAccessBlock",
    "s3buckets": "s3:GetBucketPublicAccessBlock, s3:GetBucketPolicyStatus",
    "securitygroups": "ec2:DescribeSecurityGroups, ec2:DescribeNetworkInterfaces",
    "instances": "ec2:DescribeInstances",
    "passwordpolicy": "iam:GetAccountPasswordPolicy",
    "budgets": "budgets:ViewBudget",
    "costanomaly": "ce:GetAnomalyMonitors",
}


def classify(title, section):
    for e in CATALOGO:
        if re.search(e["match"], title):
            return e
    if section in SECCION_GENERICA:
        nombre, fix = SECCION_GENERICA[section]
        return dict(id="gen_" + section, nombre=nombre, accion=fix, generico=True)
    return dict(id="gen_" + re.sub(r"\W+", "_", title)[:40], nombre=title, accion="", generico=True)


def parse_findings(md):
    """Filas de las tablas de hallazgos: (sección, sev, título, control, regiones, recursos, remediación)."""
    rows, section = [], None
    for line in md.splitlines():
        m = re.match(r"^###\s+(\w+)", line)
        if m:
            section = m.group(1)
        if line.startswith("## Brechas"):
            break
        if not line.startswith("| "):
            continue
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        if len(c) == 6 and c[0] in SEV_ORDER:
            title = re.sub(r"\s*_\(también en .*\)_$", "", c[1])
            rows.append(dict(section=section, sev=c[0], title=title, control=c[2],
                             regions=c[3], resources=c[4], fix=c[5]))
    return rows


def parse_gaps(md):
    out, inside = [], False
    for line in md.splitlines():
        if line.startswith("## Brechas"):
            inside = True
            continue
        if inside and line.startswith("## "):
            break
        if inside and line.startswith("| ") and not line.startswith("| Check"):
            c = [x.strip() for x in line.strip().strip("|").split("|")]
            if len(c) >= 3:
                out.append(dict(check=c[0], status=c[1], regions=c[2], detail=c[3] if len(c) > 3 else ""))
    return out


def first_ids(rows, pat):
    for r in rows:
        m = re.search(pat, r["resources"])
        if m:
            reg = r["regions"].split(",")[0].strip()
            return m.group(0), (reg if re.match(r"^[a-z]{2}-[a-z]+-\d$", reg) else "<región>")
    return None, "<región>"


def detected_ports(rows):
    found = []
    for r in rows:
        m = re.search(r"Internet: (.*?)(?: \(SG no asociado.*)?$", r["title"])
        if not m:
            continue
        for p in m.group(1).split(", "):
            name, _, num = p.rpartition("/")
            if (name, num) not in found:
                found.append((name, num))
    return found


def fill(tpl, rows):
    sg, r = first_ids(rows, r"sg-[0-9a-f]+")
    inst, r2 = first_ids(rows, r"i-[0-9a-f]+")
    ports = detected_ports(rows)
    reg = r if sg else r2
    return tpl.format(r=reg, sg=sg or "<sg-id>", i=inst or "<instance-id>",
                      p=ports[0][1] if ports else "<puerto>")


def ordered_groups(rows):
    groups = {}
    for row in rows:
        e = classify(row["title"], row["section"])
        g = groups.setdefault(e["id"], dict(entry=e, rows=[]))
        g["rows"].append(row)
    for g in groups.values():
        g["sev"] = min((r["sev"] for r in g["rows"]), key=lambda s: SEV_ORDER[s])
    return sorted(groups.values(), key=lambda g: (SEV_ORDER[g["sev"]], -len(g["rows"])))


def identity_denied(tsv):
    """Checks cuyo error dice 'no identity-based policy allows' (coverage.tsv junto al informe)."""
    out = set()
    if tsv and os.path.exists(tsv):
        for line in open(tsv, encoding="utf-8", errors="replace"):
            c = line.rstrip("\n").split("\t")
            if len(c) >= 4 and c[2] == "denied" and "because no id" in c[3]:
                out.add(c[0])
    return out


def ok_checks(tsv):
    """Checks con al menos una región leída correctamente (coverage.tsv junto al informe)."""
    out = set()
    if tsv and os.path.exists(tsv):
        for line in open(tsv, encoding="utf-8", errors="replace"):
            c = line.rstrip("\n").split("\t")
            if len(c) >= 3 and c[2] == "ok":
                out.add(c[0])
    return out


def account_sections(md, tsv=None):
    rows = parse_findings(md)
    groups = ordered_groups(rows)
    plan = ["## Plan de acción priorizado", "",
            "_Plazos sugeridos según la severidad; ajustar al criterio de riesgo del cliente._", "",
            "| # | Acción recomendada | Severidad | Plazo sugerido |", "|---|---|---|---|"]
    for n, g in enumerate(groups, 1):
        accion = g["entry"].get("accion") or g["rows"][0]["fix"] or g["entry"]["nombre"]
        plan.append("| %d | %s | %s | %s |" % (n, accion, g["sev"], PLAZO[g["sev"]]))
    if not groups:
        plan.append("| — | Sin hallazgos que remediar (revisar las brechas de cobertura) | — | — |")
    plan.append("")

    C = ["## C. Explicación de hallazgos y recomendaciones", "",
         "Para cada tipo de hallazgo: qué se encontró en esta cuenta, qué significa, por qué es un riesgo, "
         "qué hacer y cómo verificarlo. Los comandos de verificación son de solo lectura; los de remediación "
         "son ejemplos para el equipo dueño de la cuenta, a aplicar con su proceso de cambios "
         "(esta auditoría no modificó nada).", ""]
    for n, g in enumerate(groups, 1):
        e, rs = g["entry"], g["rows"]
        C += ["### C%d %s" % (n, e["nombre"]), "",
              "**Severidad:** %s · **Plazo sugerido:** %s" % (g["sev"], PLAZO[g["sev"]]), "",
              "**Qué se encontró en esta cuenta:**", ""]
        for r in sorted(rs, key=lambda r: SEV_ORDER[r["sev"]]):
            C.append("- %s: %s — %s (%s)" % (r["sev"], r["title"], r["resources"] or "cuenta", r["regions"]))
        C.append("")
        if e.get("generico"):
            if rs[0]["fix"]:
                C += ["**Recomendación:** " + rs[0]["fix"], ""]
            continue
        C += ["**Qué significa:** " + e["que"], "", "**Por qué es un riesgo:** " + e["riesgo"], ""]
        if e.get("puertos"):
            for name, num in detected_ports(rs):
                C.append("- **%s/%s**: %s" % (name, num, PUERTOS.get(name, "servicio sensible.")))
            C.append("")
        C += ["**Recomendación:**", ""]
        C += ["%d. %s" % (k, p) for k, p in enumerate(e["pasos"], 1)]
        C.append("")
        if e.get("nota"):
            C += ["**Nota:** " + e["nota"], ""]
        if "aws-controltower" in " ".join(r["resources"] for r in rs):
            C += ["**Contexto:** el trail `aws-controltower-BaselineCloudTrail` lo gestiona AWS Control Tower "
                  "como trail de organización; es habitual que su estado solo pueda consultarse desde la cuenta "
                  "de gestión (hipótesis, no verificada).", ""]
        C += ["**Cómo verificar (solo lectura):**", "", "```", fill(e["verificar"], rs), "```", ""]
        if e.get("remediar"):
            C += ["**Ejemplo de remediación (cambio; lo aplica el dueño de la cuenta):**", "",
                  "```", fill(e["remediar"], rs), "```", ""]
        C += ["**Referencias:** " + e["refs"], ""]
    if not groups:
        C += ["_Sin hallazgos. Revisar la sección D: una comprobación sin permiso no equivale a un resultado limpio._", ""]

    gaps = parse_gaps(md)
    D = ["## D. Cómo cerrar las brechas de cobertura", "",
         "Las comprobaciones de abajo no pudieron evaluarse. Para la siguiente auditoría hace falta concederlas "
         "a la identidad de auditoría (usuario o rol IAM) o justificar por qué no aplican. La política "
         "administrada de AWS `SecurityAudit` cubre la mayoría de estas acciones; confirmar `ce:*` y "
         "`trustedadvisor:*` en su versión vigente.", "",
         "| Comprobación | Estado | Regiones | Permiso o acción necesaria |", "|---|---|---|---|"]
    for gp in gaps:
        st = re.sub(r"^\S+\s+", "", gp["status"]) if not gp["status"][:1].isalnum() else gp["status"]
        if "not_enabled" in st:
            need = "El servicio no está habilitado: ver la recomendación correspondiente en la sección C."
        else:
            need = PERMISOS.get(gp["check"], "Revisar el permiso de la operación indicada en el detalle.")
        D.append("| %s | %s | %s | %s |" % (gp["check"], st, gp["regions"], need))
    D.append("")
    obs = []
    names = sorted(identity_denied(tsv) | {gp["check"] for gp in gaps if "because no id" in gp["detail"]})
    if names:
        obs.append("En %s el error de AWS dice que ninguna política de identidad lo permite (mensaje "
                   "«…because no identity-based policy allows…», truncado en el registro a «because no id»): falta el "
                   "permiso en la política de la identidad de auditoría; no es un bloqueo explícito por SCP." % ", ".join("`%s`" % x for x in names))
    reg_gap = [gp for gp in gaps if gp["check"] in ("securitygroups", "instances") and "denied" in gp["status"]]
    # Solo si el mismo check sí se pudo leer en otra región (si se denegó en todas, no hay tal patrón).
    if reg_gap and ok_checks(tsv) & {gp["check"] for gp in reg_gap}:
        obs.append("EC2 y security groups se pudieron leer en unas regiones y no en otras con la misma identidad. Ese patrón "
                   "es compatible con una SCP de restricción de regiones (hipótesis: el motivo exacto quedó truncado "
                   "en el registro). Si las regiones están bloqueadas por política, tampoco deberían existir recursos "
                   "en ellas; conviene que el equipo de plataforma lo confirme y, si se quiere cobertura total, "
                   "exceptúe a la identidad de auditoría para las acciones `Describe*`.")
    if obs:
        D += ["**Observaciones:**", ""] + ["- " + o for o in obs] + [""]
    if not gaps:
        D = []
    return "\n".join(plan), "\n".join(C), "\n".join(D)


def enrich_account(md, tsv=None):
    plan, C, D = account_sections(md, tsv)
    lines = md.rstrip("\n").split("\n")
    out, inserted_plan, inserted_c = [], False, False
    for line in lines:
        if not inserted_plan and line.startswith("## Matriz de cobertura"):
            out += plan.split("\n") + [""]
            inserted_plan = True
        if not inserted_c and (line.startswith("## Información") or line.startswith("## Brechas")):
            out += C.split("\n") + [""]
            inserted_c = True
        out.append(line)
    if not inserted_plan:
        out += [""] + plan.split("\n")
    if not inserted_c:
        out += [""] + C.split("\n")
    if D:
        out += [""] + D.split("\n")
    return "\n".join(out) + "\n\n" + MARK + "\n"


def enrich_summary(md, account_files):
    # Solo el informe más reciente de cada cuenta (la carpeta puede tener corridas anteriores).
    latest = {}
    for f in account_files:
        m = re.search(r"aws-security-audit-(\d{12})-(\d{8}-\d{6})\.md$", os.path.basename(f))
        key, stamp = (m.group(1), m.group(2)) if m else (f, "")
        if key not in latest or stamp > latest[key][0]:
            latest[key] = (stamp, f)
    account_files = sorted(v[1] for v in latest.values())
    stats = {}
    denied = {}
    for f in account_files:
        amd = open(f, encoding="utf-8").read()
        acct = re.search(r"cuenta (\d{12})", amd)
        acct = acct.group(1) if acct else f
        for g in ordered_groups(parse_findings(amd)):
            s = stats.setdefault(g["entry"]["id"], dict(entry=g["entry"], accts=set(), sev=g["sev"]))
            s["accts"].add(acct)
            if SEV_ORDER[g["sev"]] < SEV_ORDER[s["sev"]]:
                s["sev"] = g["sev"]
        for gp in parse_gaps(amd):
            if "denied" in gp["status"]:
                denied.setdefault(gp["check"], set()).add(acct)
    items = sorted(stats.values(), key=lambda s: (SEV_ORDER[s["sev"]], -len(s["accts"])))
    n = len(account_files)
    S = ["## Recomendaciones generales (programa multi-cuenta)", "",
         "Con %d cuentas, corregir cuenta por cuenta es lento y vuelve a desviarse. Para cada tipo de hallazgo se "
         "propone una acción que se aplica una vez a nivel de organización. La explicación detallada, la "
         "evidencia y los comandos de verificación están en la sección C de cada informe de cuenta." % n, "",
         "| Hallazgo | Severidad máx. | Cuentas afectadas | Acción recomendada |", "|---|---|---|---|"]
    for s in items:
        e = s["entry"]
        S.append("| %s | %s | %d | %s |" % (e["nombre"], s["sev"], len(s["accts"]), e.get("accion") or "—"))
    S.append("")
    k = 0
    for s in items:
        e = s["entry"]
        if e.get("generico"):
            continue
        k += 1
        S += ["### R%d %s (%d de %d cuentas)" % (k, e["nombre"], len(s["accts"]), n), "",
              "**Qué es y por qué importa:** %s %s" % (e["que"], e["riesgo"].rstrip(":") + ("." if e["riesgo"].endswith(":") else "")), "",
              "**Estrategia a escala:** " + e["escala"], "",
              "**Plazo sugerido:** " + PLAZO[s["sev"]], ""]
        if e.get("nota"):
            S += ["**Nota:** " + e["nota"], ""]
    if denied:
        S += ["### Permisos necesarios para la siguiente auditoría", "",
              "Comprobaciones denegadas a la identidad de auditoría (número de cuentas afectadas). Mientras sigan denegadas, "
              "la ausencia de hallazgos en esas áreas **no** significa que estén bien configuradas.", "",
              "| Comprobación | Cuentas | Permiso necesario |", "|---|---|---|"]
        for chk, accts in sorted(denied.items(), key=lambda x: (-len(x[1]), x[0])):
            S.append("| %s | %d | %s |" % (chk, len(accts), PERMISOS.get(chk, "—")))
        S += ["", "Recomendación: asignar a la identidad de auditoría la política administrada "
              "`SecurityAudit` (más `ViewOnlyAccess`) y, si hay una SCP de restricción de regiones, exceptuarla "
              "para acciones de solo lectura.", ""]
    block = "\n".join(S)
    lines = md.rstrip("\n").split("\n")
    out, done = [], False
    for line in lines:
        if not done and line.startswith("## Cuentas"):
            out += block.split("\n") + [""]
            done = True
        out.append(line)
    if not done:
        out += [""] + block.split("\n")
    return "\n".join(out) + "\n\n" + MARK + "\n"


def main(argv):
    out_dir = None
    if argv[:1] == ["--out-dir"]:
        out_dir, argv = argv[1], argv[2:]
    if not argv:
        sys.exit(__doc__)
    accounts = [f for f in argv if not os.path.basename(f).startswith("RESUMEN")]
    for f in argv:
        md = open(f, encoding="utf-8").read()
        if MARK in md:
            print("[omitido, ya ampliado] " + f)
            continue
        if os.path.basename(f).startswith("RESUMEN") or md.startswith("# Resumen"):
            accs = accounts or sorted(glob.glob(os.path.join(os.path.dirname(f) or ".", "aws-security-audit-*.md")))
            new = enrich_summary(md, accs)
        else:
            tsv = f[:-3] + ".coverage.tsv" if f.endswith(".md") else None
            if not (tsv and os.path.exists(tsv)):
                tsv = os.path.join(os.path.dirname(f) or ".", "coverage.tsv")
            new = enrich_account(md, tsv)
        dst = os.path.join(out_dir, os.path.basename(f)) if out_dir else f
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(dst, "w", encoding="utf-8") as fh:
            fh.write(new)
        print("[ampliado] " + dst)


if __name__ == "__main__":
    main(sys.argv[1:])
