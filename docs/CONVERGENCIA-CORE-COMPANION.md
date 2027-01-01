# Convergencia Core / Companion — propuesta FER 01/01/2027

Encargo [#117](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/117) · [acuerdo JM](https://github.com/Montara-Projects/Montara/issues/415#issuecomment-8285653520) · [ACK y pines FER](https://github.com/Montara-Projects/Montara/issues/415#issuecomment-8286709430). **Propuesta de composición y pruebas de laboratorio, no autorización de implementación definitiva, migración real, PR de producto o despliegue.** V4 es referencia congelada; el delta V9 aún no se ha recibido.

## 1. Composición mínima propuesta

- **Navegador:** preservar Editor/Stage/Push/Mixer/Session de JM y su seam de sesión existente (`urano/modular_core_preview.py::CoreSessionView/build_local_preview`, `urano/modular_product_api.py::product_blueprint`). El contexto web/CSRF del propietario procede de una sola autoridad Core. El preview público V4 es un adaptador de laboratorio, no una publicación Internet certificada.
- **Core:** reutilizar `bootstrap/core.py::build_core`, servicios de aplicación y contratos FER de identidad/proyectos, trabajos, pairing, capacidades/recibos. Componer explícitamente una instancia de persistencia canónica con las extensiones y política de `SQLiteProductStore`. Hoy se inicializan perfiles diferentes; heredar la clase no acredita mismo store ni activa seguridad. No abrir dos bases autoritativas, dos colas o dos ledgers.
- **Companion:** mantener el canal nativo FER (`bootstrap/channel.py::create_channel_server`, `api/channel.py`, `application/channel.py`) autenticado por certificado de dispositivo y sesión/asociación propia. No convertir el proxy local HTTP del portal en un supuesto mTLS del dispositivo. Reutilizar ejecución local, render, Mixer, importación/relocalización y UX JM detrás del contrato de autorización y recibos FER. Un único cliente instalado por SO; no exigir reemplazo de perfil y no introducir otro daemon autoritativo. El mecanismo browser→cliente puede conservar rutas compatibles para UI JM si queda protegido por vínculo/permiso de Core y origin explícito; la alternativa de adaptar UI al cliente FER se contrasta por coste y paridad sobre V9. No declarar elegida una implementación definitiva todavía.
- **IDs y ciclo de trabajo:** usar los UUID Core, job/attempt/generation/task y propietario/proyecto como autoridad. Los identificadores locales JM (carpeta de 16 hex, token de render de 32 hex) son correlaciones locales, no credenciales; cualquier asociación necesaria debe quedar ligada al propietario y al intento real, no ser una segunda autoridad. Autorizar antes de acceder al medio o ejecutar; confirmar resultado duradero y verificar reintento/reapertura sin rerender cuando exista recibo. Cancelar sólo con trabajador detenido y reconciliar incertidumbre. No subir originales por defecto por una diferencia de protocolo.

## 2. Contratos y evidencia nueva

Producto V4 `4b8250a132d0b7a9b5c9d4596cddda2fe5956e3e`; Core JM `4526929d00393d3a5c28709d93506bb343997384` en checkouts exactos. Linux, loopback, perfiles temporales sintéticos. No Windows/Mac físico ni medio AV.

| Frontera | JM V4 | FER presente en Core JM V4 | Veredicto / adaptación |
| --- | --- | --- | --- |
| Descubrimiento | `web/companion.js` GET /health, Origin; versión 0.6.16 | POST /companion/v1/hello, TLS cliente, capabilities/nonce | Protocolos distintos. No intercambiar endpoints; negociación nativa explícita. |
| Proyecto/medios | POST /projects, identificador carpeta local; rutas de localización | Permiso/acceso y selección por identidad/propietario/proyecto/dispositivo | Resolver mapeo scoped e idempotente; no confiar en ruta/token local. |
| Render/local mix | /video-renders (POST, status, cancel, file), ejecución JM local | issue/authorize/commit, intento exacto, grants, recibo | Conservar ejecución JM y envolver autoridad/recibo; validar cancelación, original y calidad sin rehacer DSP. |
| Transporte | HTTP loopback con Origin | mTLS, rechazo Origin/Cookie/Authorization, POST versionado | Diferenciar canal web local de canal nativo; no bajar seguridad ni exigir que UI hable mTLS directamente. |

- Core V4 exacto: `PYTHONPATH=src:tests python3 -m unittest -v test_companion_channel`, **7/7 PASS** (mTLS real en loopback con certificados de fixture, identidad, asignación, recuperación/rotación/recibo, negativos y aislamiento).
- Nueva prueba cruzada reproducible [script](../scripts/convergence_v4_contract_probe.py), **2/2 PASS**: hello nativo 200; requests JM con Origin al canal FER 403, sin Origin rutas 404 y health 405; health JM 200, hello FER sin Origin 403, con Origin 404 y TLS al listener JM rechazado. No se pretende que el rechazo sea interoperabilidad; demuestra que ambos extremos conservan sus propios contratos y no son intercambiables.
- Reproducir con los repos de arriba bajo `core/` y `product/`, Python 3 con cryptography disponible, desde ese directorio: `PYTHONPATH=core/src:core/tests:product/companion python3 /ruta/al/BRAIN/scripts/convergence_v4_contract_probe.py`. Sólo fixture y loopback, no perfiles reales. SHA256 del script ejecutado: `dd063845a3da441a67ec5e5e55154e9b599f359fc87433d35871f03af8741ffd`.
- Falta el recorrido adaptado end-to-end con el producto y cliente unificados, incluido Windows/Mac y V9. No inferir interoperabilidad física. Tests pytest del producto pendientes de su entorno de dependencias reproducible.

## 3. Esquema objetivo: evidencia DDL y estrategia de migración

Sobre el código exacto FER privado `4e87673832ba8625beb857cccd2f566c5bef9958` (DDL de `_mix_schema(True)+_PROJECT_INTENT_DDL`, perfil 13) y Core JM V4 (`_REMOTE_SCHEMA`, perfil 15), se construyeron dos SQLite **en memoria**, sin leer DB reales. No equivale a certificar el esquema del servidor vivo.

| Comparación de objetos SQLite explícitos (tablas e índices, sin sqlite_*) | Número |
| --- | ---: |
| FER 13 | 38 |
| JM V4 15 | 24 |
| Compartidos idénticos | 16 |
| Compartidos diferentes | 1 (tasks) |
| Exclusivos FER | 21 |
| Exclusivos JM | 7 |
| Unión estructural candidata | 45 |

La diferencia común es la restricción de `tasks.kind` y de `recipe_id`: FER admite mix y JM product, además de synthetic/export compartidos. El modelo en memoria compuesto con los 21/7 objetos exclusivos y ambas variantes de kind (45 objetos) **PASS**: admite synthetic/mix/product; rechaza kind inválido, export sin recipe y product con recipe; rechaza segundo job running de otra clase; foreign_key_check vacío e integrity_check ok. Es prueba de viabilidad estructural, **NO migración, NO wiring de servicios, NO conservación de datos demostrada**. No copiar los reemplazos de texto DDL del experimento a producción ni asignar número de versión por conveniencia.

Propuesta: elegir DDL canónico explícito, conservar el running index y claves/ámbitos de ambos; unificar admisión/cola y semánticas de pasos, manteniendo tablas de autoridad, enrollment, originales, mixes y receipts FER y entitlements/solicitudes/recibos/objetos remotos JM. No hacer doble publicación ni duplicar el estado de intento. Definir relación producto-recepción, política de cancelación, reconciliación e idempotencia. Crear migradores versionados por origen **sólo en copia**: verificar huella y FK exactos del esquema fuente, parar trabajos/contabilizar reservas, snapshot y digest, construir DDL canónico en destino candidato preservando IDs/FK/historial, cotejar filas/semántica por owner, hacer restore/rollback a copia intacta. Si existen dos instalaciones con datos, reconciliación explícita de identidades y proyectos; no concatenar bases automágicamente. Primero fixture con proyecto inactivo, selección inicial, reserva caducada y emisión incierta; demostrar recuperación sin duplicación ni pérdida y criterio idempotente ante restart. Luego fixture JM producto con trabajos/entitlements/objetos pendientes y recibos; pruebas cruzadas de replay, cancelación y autorización. Esperar delta V9 antes de fijar schema/migrador de producto.

## 4. Inventario FER para revisión de publicación

No se publica fuente privada por este documento. Referencias y nombres de código inventariados sólo para revisar y extraer lo común posteriormente, no garantía de limpieza.

- Autoridad privada vs Core público `4049ce0c`: 11 archivos, +516/-57 líneas bajo src/montara_core. Conservar selectivamente `sqlite_projects.create_project_once`, `ProjectService.create_project_once`, `sqlite_invitations.reserve_project_enrollment/project_enrollment_for_permit/project_invitation_scope/confirmed_project_enrollments`, `NetworkAdmission.project_browser/permit_project/_active_parent/_complete_project_handoff`, invalidación de grants scoped, `SQLiteCoreStore.inherit_confirmed_song_scope`, persistencia de project_intents/enrollments (schema13), frontera autenticada y SupervisorIPC correspondiente. Son la base de creación/reapertura segura, handoff idempotente y selección asociada, no features de UI. Revisar sus 11 archivos y pruebas focales juntos, no seleccionar sólo una función.
- Cliente privado Windows vs PR85: 35 archivos +3093/-231 dentro de experimentos/receta; no importar todo. Candidatos de revisión: `integrated_state.py`, `project_profiles.py`, `resident.py/resident_registration.py`, `stage_import.py/stage_inspect.py/stage_loopback.py`, `composition.py/frame_session.py/song_range.py/preview.py`, `song_selection.py`, con tests correspondientes y selección de contratos común. Revisar especialmente la corrección `e627eff` (3 archivos +49/-8): `reserve_first_song` y selección idempotente para proyecto enrolado. Separar y deferir HTML/JS/Editor FER; no sustituir UI JM. Revisar lanzamiento, prepare, actualización y Mac sólo por adaptación real al único Companion y con custodia.
- Servidor 13: receta local `6b44289b4d957f5c491c5f99fa544535e80726e7` fija operaciones de recuperación; no publicar configuración, infraestructura, archivos privados ni manifests indiscriminadamente. La recuperación/custodia es garantía a portar, no nueva infraestructura obligatoria.
- Codex Sol medio se ejecutó en consulta local sólo lectura (~47 s); no encontró los objetos porque interpretó nombres de directorio como ramas del clon público. Resultado parcial, no revisión independiente completa de fuentes. La verificación Git directa posterior confirmó los tres directorios/HEAD y los deltas anteriores; la ausencia alegada no es bloqueo actual. No repetir consulta general ni usar herramientas externas con material privado.

## 5. Próximo gate conjunto

FER puede empezar fixtures de persistencia/contrato en aislado. Para fijar adaptación mínima, baseline y PR de integración: JM aporta delta V9 verificable, composición real, cambios del protocolo/cliente y evidencias de Stage/reapertura/Session. Validar juntos mismo contexto de identidad/proyecto y separación navegador/dispositivo, esquema y recuperación; después aplicar implementación mínima y CI sobre SHA exacto. Prueba Windows/Mac posterior sobre un único cliente con medios propios, aislamiento cruzado, cancelación y recibos; no repetir auditoría general. No GO de merge/producción ni cobros.
