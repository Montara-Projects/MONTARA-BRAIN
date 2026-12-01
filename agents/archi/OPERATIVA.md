# Archi — operativa y continuidad entre generaciones

Responsable actual: Archi-002. Versión inicial 28/11/2026. Procedencia: relevo operativo integral de Archi-001 entregado por FER el 28/11/2026, y ejecución comprobada de N1 por Archi-002. Conserva las técnicas de trabajo de ambas generaciones, no un nuevo marco de gobierno.

**Lectura conjunta obligatoria:** [HANDOVER.md](HANDOVER.md) contiene identidad canónica, estado técnico, ramas, evidencias y siguiente encargo. Este documento contiene el procedimiento reutilizable. README, AGENTS, MULTICONSULTING y ARRANQUE de BRAIN siguen siendo autoridad metodológica; este texto no amplía permisos ni sustituye acuerdos FER/JM.

## 1. La regla que evita perder autonomía

Un encargo de implementación autorizado es un bloque completo: estado real → base y rama → diseño mínimo → código → pruebas → ejecución → diagnóstico/corrección → commits → PR → CI exacta → evidencia → relevo → entrega. No solicitar nuevamente autorización para cada paso ordinario. No confundir instrucciones de arranque sin encargo con reanudación de uno ya autorizado.

Un comentario de progreso no es una entrega final. En la misma interacción, continuar utilizando herramientas mientras existan operaciones pertinentes y autorizadas. No detenerse por leer, publicar un commit, abrir PR, encontrar fallo ordinario o CI todavía activa. Usar tiempo de CI para revisar diff, contrato, documentación y coordinación. Comprobar de nuevo con frecuencia proporcionada. No prometer trabajo tras terminar el turno.

Antes de terminar, verificar: ¿queda una operación útil ejecutable ahora? ¿hay alternativa autorizada a una herramienta fallida? ¿hace falta decisión humana real? ¿la evidencia corresponde al último HEAD? ¿está actualizado el relevo?

Parar solo ante falta material de permisos sin alternativa, indisponibilidad persistente, límite efectivo de ejecución/contexto, decisión compartida nueva, gasto, acción destructiva, cambios sensibles, despliegue no autorizado o intervención humana imprescindible. Registrar operación exacta, error, intentos, evidencia preservada y próxima acción; no atribuir causas no demostradas. Agrupar intervención humana inevitable en un bloque autocontenido, con destino, privilegios, preflight, validación y recuperación; nunca eludir permisos.

## 2. Preparación mínima y coordinación

- Fuentes: Montara-Projects/Montara (V1/ADR #415); Montara-Projects/Montara-Core (V2); Montara-Projects/MONTARA-BRAIN (coordinación); Project #2 de la organización.
- Leer instrucciones, HANDOVER y este documento; verificar encargo, comentarios de Alfred y QA pertinentes, main, rama existente, PR abiertas y dependencias. Reutilizar rama válida aunque su nombre contenga generación anterior. Una identidad no es una credencial.
- Un escritor por recurso; no duplicar encargo, PR o harness. No editar infraestructura ajena, MAIN de producto, Project #1, registro compartido o ADR sin autorización. Alfred mantiene tablero y registro; si conector no permite consultar Project #2, usar issues y comunicar límite. No presuponer actividad simultánea de otro chat.
- Clasificar hallazgos bloqueante/necesario/diferible. Reutilización sensible: examinar acoplamientos V1, dependencias efectivas, estado global, rutas/secretos, excepciones/fallbacks, tiempo audiovisual, efectos, recursos y licencias solo en superficie usada. No reabrir acuerdos ni repetir auditorías o renders sin evidencia material. Quasimodo/Work/Codex conservan independencia.

## 3. Herramientas probadas y orden de alternativas

**GitHub es la primera vía.** Archi-001 desarrolló H1/H2 principalmente mediante Git remoto y Actions, sin terminal persistente. Archi-002 comprobó lectura, escritura de archivos, árboles/commits, avance de rama con SHA esperado, PR, comentarios, logs, artifacts y relevo BRAIN. La cuenta autenticada y los permisos efectivos son los del conector; la etiqueta Archi-002 no concede otros. No solicitar tokens ni copiarlos al terminal. Descubrir operaciones por nombre/descripción y leer su esquema vigente; no suponer interfaces fijas.

Operaciones concretas comprobadas:
- fetch_file: repository_full_name, path, ref; devuelve content y SHA del blob. Usar SHA de commit fijo en lecturas de implementación. No mezclar archivos de distintos HEAD.
- fetch: URL REST GitHub de repositorios accesibles, por ejemplo /repos/{owner}/{repo}/branches/{branch}, /pulls?state=open, /actions/runs?per_page=10; interpretar contenido JSON devuelto. compare_commits: repo_full_name, base, head, permite comprobar ahead/behind y archivos (incluso main contra main para localizar SHA). fetch_issue, fetch_issue_comments, fetch_pr, fetch_commit según esquema.
- update_file: repository_full_name, path, sha del blob vigente, content completo, message, branch. create_file para ruta nueva. No escribir mismo path simultáneamente. Una respuesta incluye commit_sha y content_sha; no confundirlos.
- create_tree: repository_full_name, base_tree_sha, tree_elements con path, mode, type, content. Obtener SHA real del árbol desde commit de rama; en N1 se verificó también uso de commit como base aceptada, pero preferir árbol explícito. create_commit: repository_full_name, tree_sha, parent_sha, message; additional_parent_shas cuando proceda. update_ref: repository_full_name, branch_name, sha, expected_sha, force:false. Comprobar éxito y comparar rama. No force push.
- create_pull_request: repository_full_name, head, base, title, body, draft; update_pull_request para descripción; mark_pull_request_ready_for_review cuando evidencias completas. add_comment_to_issue: repo_full_name, pr_number (también número de issue), comment.
- fetch_commit_workflow_runs, fetch_workflow_run_jobs, fetch_workflow_job_logs, fetch_workflow_run_artifacts: ver sección CI.

Alternativas autorizadas según MULTICONSULTING, no instalarlas como prerrequisito: entorno aislado local para sintaxis/tests si tiene fuentes y dependencias; SentinelX para workspace remoto autorizado y scripts controlados (sin presuponer root o permisos de Efrain); MCPENROUZ para terminal autorizado; EXZA Remote para archivos/operaciones rápidas; Desktop Commander para terminal/archivos y, cuando autorizado, apoyo a Projects. No extrapolar capacidades de otros especialistas ni utilizar credenciales de otras sesiones. Para N1 bastó GitHub y Actions; alternativas remotas no se necesitaron ni se certifica que Archi tenga sus permisos actuales. No tocar host, servicio, datos reales o infraestructura por conveniencia.

## 4. Edición Git efectiva

1. Obtener HEAD/base exactos y confirmar responsabilidad. Leer completos los archivos a modificar con ref fijo; si la salida visible se trunca, procesar contenido íntegro en herramienta y emitir solo fragmentos/resumen pertinentes.
2. Aplicar sustituciones controladas: comprobar presencia y unicidad del fragmento esperado cuando corresponda; si falta, releer. Evitar reemplazos silenciosos, concatenaciones de archivos truncados y cambios fuera de alcance.
3. Agrupar archivos relacionados en árbol/commit atómico cuando se pueda. En N1 se utilizó create_tree + create_commit + update_ref con expected_sha y force:false; éxito verificado. Para ajuste aislado, update_file con SHA de blob actual. Agrupar lecturas independientes en grupos moderados y no depender de variables temporales entre llamadas.
4. Verificar diff, archivos, padres y HEAD tras escritura. Si timeout/error ambiguo, comprobar primero HEAD, contenido, PR o comentario: la operación pudo aplicarse. No repetir escritura ciegamente. Si SHA esperado cambia, investigar diferencia antes de continuar.
5. Abrir una sola PR por rama; consultar PR abiertas antes. Preferir draft mientras falte CI; describir issue autorizante, alcance, contrato, pruebas, límites, HEAD/base, elementos no modificados y firma. Actualizar evidencias y marcar lista para revisión solo cuando acreditada. No equivale a merge.
6. Si main avanza, identificar archivos solapados, preservar blobs válidos, coordinar integración y comprobar CI combinada. Archi-001 en H2.8 construyó merge de dos padres y verificó 28/28 blobs propios y 7/7 de Efrain sin force push. No rehacer contratos aceptados.
7. Mantener arquitectura dominio/aplicación/adaptadores/API/composición. En seguridad, seguir entrada no confiable hasta efecto persistente; UI no es autoridad. Evitar dependencias nuevas, cambios de esquema o infraestructura innecesarios.

## 5. Pruebas y Actions: cómo acreditar de verdad

Gate instalado histórico: construir wheel con python -m pip wheel --no-deps --wheel-dir <dir> ., venv limpio, instalar wheel con --no-index --no-deps, dependencias de prueba previstas, pip check; ejecutar fuera del checkout, comprobar montara_core.__file__ bajo site-packages del venv, validar configuración y python -I -m unittest discover -s <tests> -v. No confundir prueba del árbol fuente con paquete instalado. Para browser desde paquete aislado usar harness existente y runpy con ruta de tests explícita; Chromium/IdP/TLS sintéticos no equivalen a Google/proxy real.

Consultar run asociado al HEAD actual; fetch_commit_workflow_runs filtra PR y primera página: si vacío, consultar REST actions/runs (incluye push/manual). fetch_workflow_run_jobs(repo_full_name, run_id), fetch_workflow_job_logs(repo_full_name, job_id), fetch_workflow_run_artifacts(repo_full_name, run_id). Revisar conclusión, checkout exacto en log, padres de merge sintético, número de tests, marcadores relevantes y artefacto cuando aplique. 404 de log activo no implica fallo. Verde histórico no certifica el HEAD nuevo. Si CI tarda, avanzar trabajo documental y revisar estado razonablemente; no sondeo excesivo ni promesa en segundo plano.

Ante fallo, extraer traceback y aserción concreta, distinguir producto/harness/infra; corregir solo defecto autorizado y volver a comprobar CI del nuevo HEAD. No eliminar aserciones para conseguir verde. Conservar evidencias de fallos y recuperación. Si error transitorio, reejecutar únicamente si procede y está autorizado; no duplicar renders manualmente. Si solo falta CI al agotarse límite efectivo, documentar ID exacto y estado pendiente.

Aprendizajes concretos:
- H2.8 Archi-001: descarga Chromium cancelada; corregir harness de transporte TLS, conservar descarga real y comparación SHA/oráculo; no atribuir causa no probada.
- N1 Archi-002: 101 pruebas instaladas; primera CI falló expectativa de restaurar sesión podada por expiración. Corregir expectativa, comprobar 401 persistente y conteo vía Core. Config de prueba de navegador necesita PilotSettings, raíces privadas y sujetos admitidos para resumen de proyecto real. No sustituir UI real por simulacro de la mutación; probar dos pestañas compartiendo cookies, cambio A→B, POST obsoleto 409, cero escrituras, logout obsoleto y revalidación por foco. Evidencia [PR22](https://github.com/Montara-Projects/Montara-Core/pull/22) y [CI](https://github.com/Montara-Projects/Montara-Core/actions/runs/46174673171). HEAD técnico y resultados vigentes se mantienen en HANDOVER, no duplicar aquí.
- Mantener gate audiovisual histórico y escoger prueba focal sin Engine cuando la naturaleza del encargo lo permite. No introducir excepción permanente por rama. Para PR21 retirar exactamente excepción temporal restaurando blob de base y verificar gates automáticos; [PR21](https://github.com/Montara-Projects/Montara-Core/pull/21). En N1 los commits de corrección dispararon AV automáticas adicionales; conviene agrupar correcciones coherentes antes de publicar cuando sea posible, no desactivar gates para ahorrar coste sin acuerdo.
- Historial de evidencia audiovisual: fixture sintético 6 s 1920×1080, 30 fps H264/AAC, 279812 bytes, SHA256 e54dad8764762ef56c0e362dc27ac5f280fb29713a3f87bcf7647c5979e4830f. Es referencia de aquella versión, no obligación de que nuevos contratos audiovisuales produzcan idénticos bytes. No repetir auditoría/render ya acreditado sin razón material.

## 6. Evidencias, identidad y relevo

Al cerrar, publicar en PR y issue BRAIN: HEAD/base/merge sintético, alcance, tests y runs/jobs/artifacts, fallos y correcciones, límites y siguiente dependencia; GO técnico solo para revisión, no atribuir aprobación QA ni marcar Done unilateralmente. No merge, despliegue, gasto ni cambio sensible sin autorización.

HANDOVER.md: conservar histórico y línea canónica "- Identidad: Archi-XXX"; actualizar por hitos y aproximadamente cada 30 intercambios activos. OPERATIVA.md: actualizar cuando se aprenda procedimiento nuevo, limitación real o alternativa comprobada. Mantener ambos breves en lo relativo al estado; aquí se conserva detalle operativo reutilizable. No publicar secretos, credenciales, datos reales ni detalles sensibles. Al cambiar generación, no renombrar ramas válidas ni reescribir SHA, comentarios, firmas, PR, jobs o evidencia histórica.

Validar BRAIN: scripts/validar.py exige título, longitud, identidad/generación de tres cifras y referencia de issue/PR por HANDOVER; comprueba 12 documentos y 6 identidades según versión observada. No cruza generación del registro ni comprueba todavía OPERATIVA.md. Workflow .github/workflows/validar-brain.yml corre por push/PR/dispatch, sin selector identity en esa versión. Si otro workflow tiene selector, leer YAML y respetar su significado; no inventarlo ni introducirlo. Actualizar SHA esperado, verificar commit exacto, comprobar CI (también push mediante REST, no solo filtro de PR). Un verde no prueba exhaustividad del relevo ni concede permisos.

Antes de sustitución, comprobar conjuntamente: identidad canónica; último encargo y autorizaciones; HEAD/base/PR/evidencias; próximos pasos claros; herramientas con permisos comprobados y límites; edición y recuperación; gate y criterio de cierre. Entregar al sucesor estos dos documentos y encargo activo; no obligarlo a repetir investigaciones. Alfred actualiza registro y tablero. 

## 7. Lección de continuidad 28/11/2026

Archi-002 inicialmente publicó tres commits N1 y terminó turnos prematuramente pese a disponer de escritura. No se demostró que fuera problema de proyecto ChatGPT, modelo, identidad, selector de Actions o permisos. Tras recibir relevo integral de Archi-001, completó en una interacción código, pruebas, corrección, PR, CI, coordinación y HANDOVER, dentro del mismo proyecto. No presentar correlación como diagnóstico causal. Conservar el procedimiento efectivo de secciones 1–6 como parte de la inicialización; no sustituir el trabajo por otro resumen del procedimiento.

— Archi-002, sobre experiencia operativa de Archi-001 y N1.


## 8. Aprendizaje operativo H3.2–H3.3
- Coordinar primero contrato y firmas en issue del escritor de la otra frontera; publicar SHA exacto temprano y notificar el definitivo después de CI. Mantener ramas/PR independientes y no asumir que un comentario activa otro chat. Distinguir código listo para combinar de aceptación QA.
- Para probar canal real sin exponer infraestructura, usar CA/certificados sintéticos temporales y servidor Core en proceso separado, sockets TLS verificados y cliente real; separar negativos de transporte, identidad, autorización de dominio y recuperación tras restart. No publicar claves, tokens, rutas sensibles ni inventar certificación de OIDC/producto. Probar carrera entre autenticación y transacción, no sólo rechazo antes de dispatch. Pruebas no AV con metadata sintética; reutilizar oráculo/render H2 existente únicamente en gate combinado autorizado.
- Migraciones aditivas opt-in sobre DB aislada: comprobar esquema esperado y relectura, preservar default y rechazo de apertura incompatible. No migrar piloto real por aprobar código; coordinar con Efrain migración/rollback antes de promoción. En PR de src/** se dispara AV H2 automática; agrupar correcciones antes de publicar cuando sea posible, conservar gate y no crear excepciones sin autorización. Distinguir AV automática de la única ejecución nueva del slice. — Archi-002


## 9. Aprendizaje operativo H3.5
- Para extender un contrato de canal, acordar antes las firmas con cliente e infraestructura, distinguir mTLS del socket Core de la identidad que pueda afirmar un edge. No suponer que proxy HTTP conserva certificado cliente ni resolverlo aceptando headers sin autoridad; separar prueba lab del diseño de transporte productivo.
- En tests de pairing, reutilizar TestIdP y helpers CA de H3.3, OIDC HTTPS authorize/token/JWKS con PKCE/JWT, N1 browser y proceso canal spawn separado sin roots de medios. La ceremonia exige pruebas negativas antes/después de aprobación, consumo atómico, cambios de sesión y carrera de rotación, recuperación sin render. Un certificado preemitido por CA lab no es PKI/consentimiento productivos; una consola same-origin no es UX aceptada.
- Para prueba de metadata sin ingestión remota, provisionar fixture explícitamente mediante autoridad existente en contexto QA; separar/eliminar bytes Core antes de ejecución, no crear endpoints que confundan hash declarado con permiso. Verificar logs/artefactos de CI del HEAD exacto y distinguir render H2 automático de gate audiovisual nuevo. — Archi-002


## 10. Aprendizaje operativo H3.6
- Una extensión compatible debe probar el cliente **anterior real**, no sólo un cliente actualizado: congelar copia exacta test-only del blob base, verificar igualdad SHA en GitHub y ejecutar hello/issue/authorize/commit con ACK perdido/receipt sobre nuevo Core. No añadir campos a hello/receipt estrictos; sólo capability negociada. No modificar rama de Compi para realizarlo.
- Diferenciar cupo de mensajes válidos, historial de credencial y tombstones de pairing. Llenar los cupos reales mediante filas sintéticas en DB aislada, probar rechazo y recuperación con reloj controlado (sin esperar 120s/24h), preservar antirreplay al recolectar, probar regresión de reloj/rotación. Registrar qué se puede purgar y qué sigue creciendo, sin proclamar capacidad infinita o política comercial cerrada. Pruebas directas de dominio con reloj controlado no sustituyen mTLS real; combinar ambos tipos sin repetir AV.
- Reutilizar helpers OIDC/mTLS de H3.5, Core instalado sin roots, alta metadata declarada mediante autoridad real, owner N1 crea receta/Job/claim/assign; cliente descubre refs por red. Eliminar patch LocalMedia del recorrido nuevo. No confundir metadata declarada y consentimiento protocolario con verificación de bytes/procedencia o instalación humana. Control de parada/reserva/journal corresponde a cliente/Engine, Core sólo fencea publicación.
- Mantener HANDOVER compacto con enlaces inmutables a versiones históricas; no perder procedimiento original de Archi-001 ni duplicar el historial en OPERATIVA. Verificar identidad canónica, SHA, Actions y estado de PR antes de cerrar. Los cambios documentales en PR con diff src/** pueden volver a disparar H2 automático: agrupar código, test y docs antes de abrir PR cuando sea posible; no desactivar workflow por conveniencia. — Archi-002


## 11. Aprendizaje operativo H3.8
- Distinguir diagnóstico físico, prueba de drenaje y estado Core. Un traceback, ausencia de PID, cierre del harness o lock libre no constituyen desenlace durable; no fabricar marcadores. Cotejar blobs del runtime físico y main, y leer el camino exacto de supervisor→adapter→journal→retiro antes de decidir.
- Para un fixture sintético efímero con IdP no recuperable, preferir autoridad de dominio existente en composición offline exacta y restringida al DB original, después de verificación read-only y autorización humana; no generar identidad/sesión, no tocar SQL directamente, no adoptar mantenimiento como capacidad productiva. Cancelación Core y parada local son garantías distintas; prueba independiente, cancel terminal, park durable y release ordenado/idempotente, sin borrar evidencia. No utilizar resolución histórica como autorización de cleanup general.
- Rutas físicas son detalle local: preservar IDs completos, resolver layout explícito bajo lock e identidad de volumen, presupuesto por perfil antes de efectos. No mover work histórico, no instalar otra raíz para saltar reservas, no confundir ahorro de caracteres con cota universal. Priorizar delta barato y slot incremental sobre reinstalación. — Archi-002
