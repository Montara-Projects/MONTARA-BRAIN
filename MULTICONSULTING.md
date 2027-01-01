# MULTICONSULTING

Método exclusivo de este piloto MONTARA-BRAIN. Todos los agentes tienen acceso al conector GitHub cuando esté autorizado. Elegir conector remoto por destino, permisos, disponibilidad, cuota y concurrencia. Priorizar herramientas específicas cuando correspondan; agrupar inspecciones compatibles en scripts acotados si el proveedor lo permite. Nunca eludir autorizaciones, cuotas, políticas o límites. Separar cambios sensibles de inspección y validación. Usar rutas explícitas, tiempos máximos, resultados compactos y pruebas sintéticas. Ante escritura incierta, verificar antes de repetir. Para trabajos largos, usar mecanismos asíncronos nativos y recuperar resultados por identificador sin sondeo excesivo.

Preferencias: SentinelX para scripts y trabajos asíncronos; MCPENROUZ para terminal persistente; EXZA para archivos y operaciones rápidas durante sesión autorizada; Desktop Commander como respaldo y acceso avanzado a Projects. No asumir acceso al mismo servidor ni cuotas independientes. No replicar credenciales de GitHub CLI entre agentes sin autorización. No acceder a otros proyectos ni a credenciales privadas. Los detalles de infraestructura quedan fuera de este repositorio público.

FER decide asignaciones y cambios de permisos. Work/Codex auditan, no orquestan.

### Revisión oficial de llamadas Desktop Commander — FER 14/12/2026
Aplicar [AGENTS.md — revisión humana de llamadas Desktop Commander bloqueadas](AGENTS.md). Ante bloqueo de llamada antes de llegar al dispositivo o confirmación pendiente del conector, si la acción es permitida y revisable: `review_device_call` inmediato con herramienta, argumentos originales y error exacto, sin reintentos ni sustituciones. FER decide mediante la revisión oficial; después verificar ejecución y continuar. No confundir bloqueo de respuesta de texto, timeout, denegación o ausencia de permisos con una llamada revisable. No usar la autorización para eludir políticas ni ampliar permisos. Todos los especialistas deben seguir esta operativa común; registrar sólo evidencia saneada.


## OpenCode — alternativa operativa de FER (01/01/2027)

OpenCode v1.19.6 está instalado en el entorno de trabajo autorizado de FER. Es una alternativa a Codex para repartir consumo y tareas, no una nueva autoridad de producto ni una autorización para intervenir en servicios. Usar Desktop Commander en el entorno autorizado existente cuando se necesite ejecutar remotamente; no publicar identificadores de dispositivos, credenciales ni datos de conexión.

### Lanzador y perfiles

El comando `montara-ai` (también `~/.local/bin/montara-ai`) selecciona modelo principal y auxiliar explícitos. Sin argumentos usa el laboratorio aislado `~/AI-LAB-OPENROUTER/workspace` y Nemotron gratuito. No activar modelos de pago por defecto.

| Perfil | ID de modelo OpenCode | Uso recomendado / coste al corte |
| --- | --- | --- |
| `nemotron` | `openrouter/nvidia/nemotron-3.5-super-vl:free` | Desarrollo ordinario y revisión; gratuito, predeterminado |
| `hy` | `openrouter/tencent/hy4.1-flash` | Implementación rápida; consume créditos |
| `deepseek` | `openrouter/deepseek/deepseek-v4.1-flash-1017` | Análisis y programación compleja; consume créditos |
| `ultra` | `openrouter/nvidia/nemotron-3-ultra-550b-a55b:free` | Segunda opinión; gratuito, experimental |
| `glm` | `openrouter/z-ai/glm-5.3:free` | Alternativa gratuita, proveedor inestable en pruebas |
| `nvidia` | Lanzador NVIDIA independiente existente | Mantiene su entorno/configuración previa; no asumir que hereda las opciones del lanzador OpenRouter |

```bash
montara-ai --list
montara-ai nemotron --show-config
montara-ai nemotron
montara-ai nemotron --dir /ruta/autorizada/proyecto
montara-ai nemotron --mcp --dir /ruta/autorizada/proyecto
montara-ai nemotron run 'Encargo concreto y acotado'
montara-ai nemotron --mcp mcp list
```

Para elegir HY o DeepSeek, sustituir el perfil sólo con autorización expresa de FER para el consumo de créditos. El cliente OpenCode directo también quedó configurado con Nemotron como modelo principal y auxiliar; preferir el lanzador para sesiones nuevas, porque desactiva los tres MCP por defecto. Activarlos explícitamente con `--mcp` sólo si el trabajo los requiere. El lanzador exige aprobación para acciones no incluidas en su lista de lectura, deniega directorios externos mediante su política y no admite sobreescribir el modelo ni aprobación automática por sus opciones habituales. No confundir esas guardas con aislamiento del sistema operativo ni con autorización de las operaciones posteriores. Elegir `--dir` de forma explícita para trabajar fuera del laboratorio.

### Verificación y límites

- PASS: configuración efectiva OpenCode consultada con `debug config` para Nemotron sin MCP y HY con MCP; modelos principal/auxiliar y activación coincidentes.
- PASS: los MCP Cloudflare, SentinelX y Desktop Commander aparecen conectados con `--mcp`; no certifica por sí solo permisos ni ejecución de cada operación.
- PASS: llamada real breve con Nemotron gratuito, respuesta OK y código de salida 0. No se hicieron llamadas de pago para validar esta configuración.
- Configuración anterior respaldada localmente, MCP y credenciales existentes preservados, NVIDIA independiente conservado. No copiar ni imprimir credenciales.
- Las funciones por modelo son recomendaciones iniciales, no garantías de fiabilidad; validar con encargos reales pequeños, pruebas de regresión y revisión independiente cuando proceda. No repetir benchmarks artificiales por rutina. Comprobar catálogo, disponibilidad, precio y límites vigentes antes de cambiar de modelo; no efectuar fallback silencioso a opciones de pago. FER prefiere informar de cuota de consultas sólo cuando se acerque al 20 % restante, si el dato está disponible.
- Acotar cada ejecución con objetivo, referencias, pruebas, tiempo y criterio de parada; consultar resultados compactos, evitar bucles de navegador, reintentos ciegos y auditorías duplicadas. Ante bloqueo material, preservar evidencias y parar. No ejecutar cambios de Montara en paralelo sobre el mismo recurso ni enviar material privado a proveedores externos sin autorización correspondiente.

La elección de herramienta/modelo no cambia el gobierno FER/JM ni el [ADR #415](https://github.com/Montara-Projects/Montara/issues/415). La convergencia de producto sigue pendiente de acuerdo expreso.

## Acceso SSH FER a servidor JM (01/01/2027)

Chema conserva administración y conectores propios de su servidor. FER tiene acceso SSH separado desde el usuario de trabajo autorizado de Oracle, con clave exclusiva y custodia privada, restricción de IP de origen, clave de host ED25519 cotejada por canal independiente y comprobación estricta. No reutiliza ni cambia SentinelX, Desktop Commander, claves ni servidor del laboratorio FER.

En Oracle, `montara-jm-ssh 'id -un'` ejecuta la comprobación mínima contra la cuenta Linux `montara-fer` del destino JM. Alta por JM y acceso real con huella exacta PASS, cuenta/grupo propios comprobados, sin sudo concedido; alias verificado. El lanzador usa configuración SSH independiente, validación estricta y sin forwarding. No imprimir claves, direcciones ni huellas en GitHub. Ante cambio de huella o de origen, detenerse y cotejar con Chema, no desactivar las guardas. La conectividad no constituye autorización de operación: sólo inspecciones de alcance expresamente acordado, ningún despliegue, instalación, modificación de servicios, permisos ni datos por iniciativa de FER. Operación del futuro servidor común se acordará por FER/JM; laboratorio FER sigue independiente hasta decisión expresa.
