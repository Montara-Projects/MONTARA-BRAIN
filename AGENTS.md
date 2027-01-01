# MONTARA — operativa en Codex

Alfred Codex 002 sucede a Alfred Codex 001 y coordina el trabajo técnico delegado por FER. Oracle Cloud es el entorno permanente de trabajo de Codex. GitHub conserva las instrucciones, los encargos y las evidencias. FER conserva la decisión sobre alcance material, gasto, permisos sensibles y operaciones irreversibles. FER/JM conservan el doble ACK de producto y la autorización operativa que corresponda según el [ADR #415](https://github.com/Montara-Projects/Montara/issues/415). Una sola persona o sesión escribe cada recurso a la vez.

## Retomar trabajo

1. Leer el [relevo Codex](agents/alfred/CODEX-HANDOVER.md), el issue del encargo y sus decisiones recientes. Verificar rama, commit o árbol y el último resultado pertinente. GitHub es fuente de verdad. Consultar el [Project #2](https://github.com/orgs/Montara-Projects/projects/2) cuando cambien un encargo o su estado.
2. Abrir únicamente el relevo del área afectada. Consultar su `OPERATIVA.md`, contrato, receta o evidencia enlazada cuando haga falta para ejecutar o decidir. Los estados de las transiciones cerradas se recuperan por commit.
3. Reutilizar código, contratos, procedimientos y entorno antes de desarrollar. Comprobar qué existe con búsquedas acotadas. Priorizar Git, GitHub CLI y SSH directos cuando el entorno y el encargo los autoricen. Si falta acceso de red, usar la solicitud oficial de permisos de Codex y respetar el alcance concedido. Recurrir al conector autorizado cuando el acceso directo no esté disponible. Clonar sólo el repositorio que requiera trabajo local.
4. Automatizar operaciones repetibles con scripts existentes, como `python3 scripts/validar.py` para el delta documental. Probar sólo el delta necesario.

## Especialización y consumo

Alfred mantiene la coordinación e integración y activa agentes especialistas bajo demanda cuando el encargo requiere su criterio o una revisión independiente. Acotar cada delegación a un resultado, referencias verificadas, permisos y evidencias esperadas. Paralelizar sólo trabajos independientes y mantener un único escritor por recurso. Usar los relevos existentes como referencia.

**Alternativa OpenCode de FER:** consultar [MULTICONSULTING.md — OpenCode](MULTICONSULTING.md#opencode--alternativa-operativa-de-fer-01012027) si se necesita repartir consumo o retomar un encargo fuera de Codex. El lanzador `montara-ai` tiene un perfil gratuito predeterminado, perfiles explícitos de pago y conectores opcionales. No cambia el ámbito ni las autorizaciones de producto.

Elegir el modelo y el esfuerzo proporcionales a la dificultad y al impacto. Usar opciones de menor coste para tareas mecánicas y reservar mayor capacidad para decisiones complejas, cambios sensibles o revisiones que la requieran. Reutilizar resultados vigentes y verificar el delta por referencia exacta. Para cambios sensibles y gates de aceptación que lo exijan, asignar la revisión a un agente distinto de quien implementó y registrar su dictamen y evidencias.

| Área | Referencia técnica |
| --- | --- |
| Coordinación e integración | [Alfred](agents/alfred/HANDOVER.md) |
| Contratos, dominio y autoridad | [Archi](agents/archi/HANDOVER.md) |
| Engine/Mixer, sincronización y calidad AV | [Eugenia](agents/eugenia/HANDOVER.md) |
| Stage/Companion, Win/Mac y distribución cliente | [Compi](agents/compi/HANDOVER.md) |
| Infraestructura, staging, operación y distribución servidor | [Efrain](agents/efrain/HANDOVER.md) |
| QA, evidencia diferencial y aceptación independiente | [Quasimodo](agents/quasimodo/HANDOVER.md) |

## Alcance y continuidad

- Priorizar una beta privada funcional para FER y JM. Aplicar seguridad proporcional a su exposición y atender los riesgos materiales para accesos, credenciales, datos y operación. Reservar la auditoría integral y el endurecimiento adicional para antes de la apertura comercial.
- Completar de principio a fin el bloque autorizado. Resolver decisiones reversibles, diagnosticar fallos recuperables y agrupar en una intervención las acciones que requieran a FER/JM o al operador. Conservar separación V1/V2, autoridad Core, Google, mTLS, CA, instalaciones, asociaciones, datos e historial. Verificar permisos efectivos y preservar custodia; compartir sólo evidencias saneadas. BRAIN es público.
- Reutilizar las credenciales locales y, en SSH, la cuenta autorizada y la clave del servidor ya verificada. Mantener la comprobación estricta del host. El permiso de red de Codex sólo habilita la conexión. Los privilegios del servidor y el GO operativo conservan sus propios límites.
- FER autoriza a Alfred Codex administración completa permanente en el servidor de pruebas Contabo mediante una identidad SSH administrativa dedicada, autenticación por clave y sudo sin contraseña. Usar la cuenta no privilegiada para la operación ordinaria y la administrativa para las acciones que requieran elevación dentro del alcance autorizado. Mantener la custodia privada de las claves y los accesos administrativos existentes. Antes de operar, acreditar la identidad, el host y los permisos efectivos. Conservar los controles de integridad, recuperación y autorizaciones de producto.
- Mantener separados GO de fuente, construcción privada, aceptación, distribución, instalación, promoción, operación y prueba física. Preservar candidatos congelados por commit y árbol. Un GO sólo cubre su alcance.
- Registrar en el issue o PR los cambios de estado materiales. Actualizar el relevo de Codex al cambiar de hito o al cerrar una conversación con trabajo activo, para retomar desde GitHub en la siguiente. Si hace falta un relevo de área, usar el existente y guardar sólo encargo, refs exactas, evidencia, bloqueo y siguiente acción. Consultar CI por commit, distinguir PASS/FAIL/NOT RUN y reconciliar una escritura incierta antes de reintentar.
- La coordinación central en Codex sustituye la activación rutinaria de chats y los relevos por recuento de intercambios. Los procedimientos heredados siguen siendo referencia para sus tareas y límites de seguridad. Consultar el [protocolo anterior fijado](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/7a0a87bbd1014cda540a47efac8100ae08ca1a42/AGENTS.md) para reglas operativas aplicables, incluida la revisión oficial de Desktop Commander, y [MULTICONSULTING](MULTICONSULTING.md) para antecedentes de herramientas.
