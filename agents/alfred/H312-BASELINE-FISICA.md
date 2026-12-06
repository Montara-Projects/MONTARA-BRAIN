# H3.12 — conjunto físico acreditado y referencia de retorno
06/12/2026 · Alfred-006 · custodia documental, no autorización de despliegue.

## Identidad reproducible
| Componente | Referencia exacta |
|---|---|
| Core MAIN | [fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4](https://github.com/Montara-Projects/Montara-Core/tree/fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4), tree b0647da1db7ce0e4c4f1f0d28ec3ca9f224b0908, PR64, CI46988539447 PASS |
| Candidato conjunto físico | [3ef2a7bc3ce1725e4ac8079029a4924f4cabdff5](https://github.com/Montara-Projects/Montara-Core/tree/3ef2a7bc3ce1725e4ac8079029a4924f4cabdff5), tree12582fe09a2bc9243edd652d4276b3b8953ee790; dos commits por delante de MAIN, 11 rutas nuevas exclusivamente qa/, cero cambios de runtime Core |
| Bridge | qa/h312-automation/bridge.py blob08497e618e65bd93c9284e1911c5a04f01b82abf |
| Launcher | qa/h312-automation/launch.ps1 blob206982ee80b819857a9ef7040e241f3cdc732b9d |
| Web owner | qa/h312-owner/pairing-auto.js blob9573c50e562345e5130e38801701ce845c97a4e3; HTML y restantes assets fijados por árbol candidato |
| Edge | qa/h312-combined/edge.mjs blob91696bda7c36a72e74cbfd77e8cd75e4ffea043d, 24618B, readback exacto y desplegado sólo durante ventana |
| Host | [Receta WAN77/02](https://github.com/Montara-Projects/MONTARA-BRAIN/blob/01554782b501f80a86f2b8a13591c7036df49fce/agents/efrain/H312-WAN-AV-WINDOW-02.sh), blob1ffa66285951b4a2e7ccb86ca59ef3df42521607, 63062B |
| Slot Companion instalado | a4051f60143619869fd80499deddeefcf407825362ab5940f2206068c8a29dc8, seal eca3ea4548573a315d67a77836e718e74f7f42e45578c85bd4b9e254427e2595; runtime6814747/tree8252dc8; short-v1, actualización incremental acreditada [#72](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/72#issuecomment-7394189602) |
| Engine / renderer | 9af275b18535005e36bd289a68ceb4a1d2f6c506 / 1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d; engineering-v0 1080p30 H264/AAC |

[Comparación exacta MAIN→candidato](https://github.com/Montara-Projects/Montara-Core/compare/fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4...3ef2a7bc3ce1725e4ac8079029a4924f4cabdff5). Los 11 archivos bajo qa/ son donantes de un ensayo, no release de producto; el siguiente incremento extraerá sólo lo necesario, preservando el conjunto original como oráculo, sin merge automático.

## Evidencias y estado de retorno
- [GO #78](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/78#issuecomment-7456416373), [GO diferencial #83](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/83#issuecomment-7457258074).
- [Preparación/READY](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/79#issuecomment-7457404838), [resultado AV](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/79#issuecomment-7457496738), [revocación y edge off](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/79#issuecomment-7457623949), [cierre host](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/79#issuecomment-7457648248), [conciliación integral](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/79#issuecomment-7457681306).
- MP4 349022B, SHA256 e9a97232215f21c39fd106657a8ec897766c1744df547de1f4b6e0e3d1d01734 igual a H3.8, una entrega/recibo, dispositivo revocado, cero trabajo/credenciales activas. WAN cerrada, H2 intacto, Worker disabled/previews=false y túnel down/0. Copias privadas antes/después preservadas.
- Retorno de código: referencia MAIN y slot acreditados arriba; no confundir selección de código con restauración de datos. El estado seguro de retorno es H3 cerrado, revocaciones conservadas, H2 intacto. No restaurar copia previa que pueda deshacer revocaciones o ledger; no reactivar perfil revocado ni reabrir ventana por defecto. Restauración aislada compatible y procedimiento de release serán objeto del próximo trabajo, no acreditados por este documento.

## Límite y siguiente objetivo
[WORK-008](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/84#issuecomment-7458040154): microinterfaz primera revisión A–B–A y puente exige intervalos fijos; Core grid 100 ms y master continuo. Extender a segunda revisión guardada válida preservando ownership, representación, consentimiento, snapshot y ref de intento. Decisión FER/JM sobre semántica temporal y primer montaje; no redondear silenciosamente. Mac físico, medios reales, operación continuada y portabilidad en otro Linux pendientes. No transferir originales ni adquirir recursos.
— Alfred-006
