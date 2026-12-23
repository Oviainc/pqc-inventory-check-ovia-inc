# Post-Quantum Inventory Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de inventario poscuántico, construido por OVIA a partir de la vigilancia de CVE y del registro de plazos de diciembre de 2026: a partir de un inventario suministrado por el operador, puntos finales TLS, certificados, claves de host SSH y claves de firma, construye el registro de exposición poscuántica contra el que migra una infraestructura. El verificador nunca se conecta a un punto final y nunca lee material de clave en bruto; los resultados son recuentos, categorías y un registro, construidos solo a partir de nombres de algoritmos.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para infraestructuras, con compilaciones actualizadas y clasificación en toda una infraestructura, es la capa de pago que se encuentra detrás.

## Historia

Diciembre de 2026 convirtió la migración poscuántica, de un punto de hoja de ruta, en un registro con fechas: la publicación de transición de la NSA del 2 de diciembre de 2026 situó las curvas de 256 bits fuera de la ruta aprobada CNSA 2.0, Cloudflare adelantó la finalización poscuántica completa a 2027, y Google fijó el 15 de marzo de 2027 como fin de la aceptación de claves de autoridad de certificación ECDSA P-256. El verificador se construyó en diciembre de 2026 para que una infraestructura pueda responder, desde su propio inventario, qué puntos finales, certificados y claves llevan exposición de cosechar ahora y descifrar después, cuáles reposan sobre una curva de 256 bits, y qué campos nunca registró el inventario. UNKNOWN nunca cuenta como un aprobado.

# Verificación de inventario poscuántico

Copyright (c) 2026 OVIA. Todos los derechos reservados.
Desarrollado y propiedad de OVIA. OVIA conserva todos los derechos de licencia.

Un verificador del lado del inventario: a partir de un inventario suministrado por el operador, puntos finales TLS, certificados, claves de host SSH y claves de firma, la herramienta construye el registro de exposición poscuántica contra el que migra una infraestructura: estado del intercambio de claves por punto final, estado de firma por certificado y por clave, exposición a curvas de 256 bits contada por separado, y preparación ML-KEM / ML-DSA señalada donde el inventario la indica. La herramienta nunca se conecta a un punto final y nunca lee material de clave en bruto: los resultados son recuentos, categorías y un registro, construidos solo a partir de nombres de algoritmos.

## Ejecución

```
python3 pqc_inventory_check.py --inventory estate.json
python3 pqc_inventory_check.py --inventory estate.csv --json
```

Códigos de salida: 1 cuando el peor veredicto es HNDL-EXPOSED o CURVE-256, 0 en caso contrario, 2 en errores de uso o de lectura.

## Veredictos

- **HNDL-EXPOSED**: solo intercambio de claves clásico: el tráfico puede cosecharse ahora y descifrarse después.
- **CURVE-256**: una curva de 256 bits (P-256, Brainpool P256r1) en un certificado, una clave o una clave de host SSH: fuera de la ruta aprobada CNSA 2.0, y las claves de autoridad de certificación sobre P-256 tocan el plazo de Google/Chrome del 15 de marzo de 2027.
- **CLASSICAL-SIG**: firmas RSA, ECDSA P-384/P-521 o EdDSA: sólidas hoy, gobernadas por los plazos de migración.
- **MIGRATING**: intercambio de claves híbrido o mixto que incluye ML-KEM.
- **PQ-READY**: el inventario indica algoritmos poscuánticos.
- **UNKNOWN**: el inventario no registra el campo. UNKNOWN nunca cuenta como un aprobado.

## Evidencia de los plazos

Publicación de transición poscuántica de la NSA (2 de diciembre de 2026): la publicación no nombra ningún algoritmo vulnerable; las curvas de 256 bits quedan fuera de la ruta aprobada CNSA 2.0 mientras P-384 y P-521 sobreviven como soluciones clásicas temporales. Cloudflare adelantó la finalización poscuántica completa a 2027. La declaración conjunta de Anthropic y OpenAI sobre criptografía sitúa la migración en el primer semestre de 2027. Google pone fin a la aceptación de claves de autoridad de certificación ECDSA P-256 el 15 de marzo de 2027 (publicación de Google del 3 de diciembre de 2026; una guía secundaria imprimió el 17 de marzo y la fecha se corrige aquí en la fuente). El registro de pasaportes (unmitigatedrisk.com) cuenta 942 certificados entre las listas maestras de la OACI y la lista alemana del 3 de diciembre, con 14 códigos de emisor que solo tienen una raíz de 256 bits: un pasaporte emitido en 2026 debe seguir verificándose en 2036.

## Límites

La preparación se juzga solo a partir de lo que el inventario indica; el verificador no puede observar una negociación en vivo. Un inventario construido a partir de suposiciones produce un registro de suposiciones, y el veredicto UNKNOWN existe para mantener visibles los campos no registrados en lugar de silenciosos.

## Licencia

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
