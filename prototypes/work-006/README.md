# WORK-006 · comprobador de evidencias

Experimento de sólo lectura del [encargo #64](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/64). Usa bibliotecas estándar de Python 3. La ficha y la captura son material de prueba de una entrega ya integrada. Para un encargo sencillo basta el comentario de cierre con sus enlaces.

## Reproducir

Desde este directorio, con un checkout de esta rama:

```sh
python3 -B -m unittest -v
python3 -B comprobar.py expediente ficha-55.json --captura lectura-55.json
python3 -B comprobar.py relevos ../..
```

Para releer la entrega pública con los mismos criterios:

```sh
python3 -B comprobar.py expediente ficha-55.json --publico
```

La lectura pública hace ocho GET para #55. Usa la issue, la PR, los dos comentarios exactos, los dos intentos de Actions y sus listas de jobs. No utiliza credenciales, logs ni el ordenador de un especialista. La captura conserva únicamente los campos necesarios de esas respuestas. El caso real contiene [PR37](https://github.com/Montara-Projects/Montara-Core/pull/37), [QA](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/55#issuecomment-7291395813) y la [decisión de cierre](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/55#issuecomment-7291529252).

## Interpretar

- `COINCIDE` significa que el dato observado concuerda con el declarado. También puede concordar un FAIL. `LOCALIZADA` confirma la existencia de una referencia. Corresponde al lector comprobar su autoría funcional, contenido, alcance y suficiencia.
- `REVISAR` señala una diferencia. `INCOMPLETO` indica ausencia, ambigüedad, lista parcial, ejecución en curso o formato desconocido. `NOT RUN` distingue límites declarados y falta de lectura autorizada del panel. Salida 0 significa cotejo sin diferencias, 1 indica diferencias o datos incompletos y 2 un error de lectura o entrada. Un 0 admite FAIL declarados y elementos NOT RUN.
- El perfil cubre una PR, una CI por punto y hasta 100 jobs por intento. Comprueba SHA completo de la PR, rama, workflow, evento, intento, conclusión y jobs nombrados. Los metadatos de Actions no certifican el checkout efectivo ni el contenido de un ZIP. Un candidato conjunto con varios padres, un checkout de prueba distinto o evidencias físicas requieren lectura específica. En una PR cerrada sin integración, la decisión de cierre también requiere interpretación humana.
- El cotejo de generaciones usa el campo de identidad del HANDOVER y la declaración de generación del registro de los seis roles. Comprueba que cada OPERATIVA existe y contiene texto. Un cambio de formato puede requerir revisión. No valida vigencia semántica. El panel sólo se compara cuando se aportan una fila identificada y un estado esperado. Su único caso de discrepancia en esta rama es sintético.

Trece pruebas reproducibles ejercitan el caso público y alteraciones deliberadas. La CI documental existente de BRAIN ejecuta su propio validador. Este experimento se ejecuta a petición, carece de ruta de escritura y no decide aceptación ni activa chats.
