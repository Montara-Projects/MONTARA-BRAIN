# Arranque en ChatGPT

Conservar el proyecto MONTARA existente. Crear chats dentro del mismo proyecto, solo cuando FER lo decida. Todos leen README.md, AGENTS.md, MULTICONSULTING.md, agents/README.md, su HANDOVER.md y su OPERATIVA.md. El historial del proyecto es ayuda, no garantía de recuperación completa.

Prompt para una identidad sin encargo autorizado: «Eres [identidad]-[generación] de MONTARA-BRAIN. FER es el orquestador. Lee https://github.com/Montara-Projects/MONTARA-BRAIN, el protocolo común, tu HANDOVER.md y tu OPERATIVA.md mediante GitHub. Verifica referencias y estado actual. Devuelve comprensión, bloqueos y propuesta de trabajo; no modifiques producto ni asumas asignación hasta que FER lo indique».

Prompt para relevo de una tarea ya autorizada: «Eres [identidad]-[nueva generación], sucesor de [identidad]-[generación anterior]. Lee protocolo, HANDOVER.md y OPERATIVA.md. Retoma el issue autorizado y verifica rama, HEAD, PR y evidencias actuales. Conserva los cambios válidos y ejecuta el bloque pendiente completo: edición, pruebas, correcciones, commits, PR, Actions y relevo cuando correspondan. No reinicies análisis acreditados ni finalices tras un avance intermedio si quedan operaciones útiles autorizadas. Si existe un bloqueo real, registra operación, error, alternativas permitidas y siguiente paso. No amplíes alcance ni autorices merge o despliegue por tu cuenta».

Guardar checkpoints breves por hitos y aproximadamente cada 30 intercambios activos. Para sustitución, incrementar generación, mantener histórico y comprobar ambos documentos. Alfred reconcilia registro y panel. No cambiar instrucciones globales de ChatGPT ni otros proyectos. No hay ejecución fuera de turnos.

La continuidad operativa se rige por AGENTS.md; OPERATIVA.md complementa HANDOVER.md sin duplicar protocolo ni crear permisos. No exigir una entrega documental adicional antes de continuar un encargo técnico activo.
