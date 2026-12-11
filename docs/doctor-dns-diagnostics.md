# Diagnósticos integrados desde DoctorDNS

Esta guía describe los seis diagnósticos de DoctorDNS que `dnswatcher` ejecuta por dominio, cómo interpreta sus estados y cómo agregar otros usando el almacenamiento JSONB genérico.

## Almacenamiento

`domain_diagnostics` guarda una fila por diagnóstico y por dominio en una corrida:

| Columna | Significado |
| --- | --- |
| `id` | Identificador interno de la fila. |
| `run_id` | Corrida de análisis (`runs.id`). |
| `domain_id` | Dominio analizado (`domain.id`). |
| `test_name` | Identificador estable del diagnóstico. |
| `status` | Resultado resumido: `ok`, `warning` o `error`. |
| `result` | Payload completo del diagnóstico en JSONB. |
| `created_at` | Fecha de creación o última actualización de la fila. |

La clave única `(run_id, domain_id, test_name)` permite actualizar el resultado de una prueba sin duplicarlo. `SaveDomainDiagnostic` serializa el payload y hace un `INSERT ... ON CONFLICT DO UPDATE`. No se agregan columnas SQL al introducir una prueba nueva.

El diagnóstico SOA también escribe su distribución completa en `soa_serial_frequencies`: una fila por serial distinto, con frecuencia, lista JSONB de servidores y marcas de serial más reciente/modal cuando se pueden determinar. La tabla se crea al iniciar la aplicación y se reemplaza transaccionalmente al guardar la distribución de una corrida/dominio. Las filas históricas migradas del esquema anterior no se pueden reconstruir en esta tabla: ese esquema no conservaba la respuesta SOA de cada servidor.

Al iniciar, `CreateTables` crea las tablas que falten. Si encuentra el esquema ancho anterior de `domain_diagnostics`, convierte sus datos disponibles al formato genérico dentro de una transacción. No se debe activar `dropdatabase` para ejecutar esa migración.

## Interpretación de `status`

- **`ok`**: el diagnóstico pudo evaluarse sobre todos los servidores pertinentes y no encontró el problema que busca.
- **`warning`**: encontró una condición que requiere atención, hubo respuestas incompletas/no verificables o no hubo datos suficientes para concluir que todo está bien. Revisa `result` para diferenciar los casos.
- **`error`**: estado admitido por la capa de persistencia, pero no asignado actualmente por estos seis diagnósticos. Los errores de consulta suelen quedar como `warning` y se detallan en el JSON.

Un `warning` no significa necesariamente que el servicio DNS esté caído: puede indicar una anomalía real o una medición incompleta. Un `ok` tampoco sustituye la lectura del payload cuando se necesita detalle por servidor.

## Diagnósticos actuales y reglas de estado

| `test_name` | Qué comprueba | `ok` | `warning` |
| --- | --- | --- | --- |
| `delegation` | Compara los NS primarios de la zona con los NS obtenidos desde la delegación padre. | Ambas listas son no vacías y coinciden. | Hay NS distintos entre zona y padre (`delegation_warning`), una lista está vacía (`delegation_unverifiable`) o falla la consulta de delegación (`delegation_error` / `delegation_unverifiable`). |
| `soa_serial_sync` | Compara y agrupa todos los seriales SOA válidos por valor y servidor. | Se observó exactamente un serial distinto y todos los NS respondieron con un serial verificable. | Hay más de un serial distinto, hay NS no verificables o no se obtuvo ningún serial. |
| `authoritative_flag` | Comprueba la respuesta SOA y el indicador DNS `AA` para cada NS primario. | Todos los NS tienen una respuesta verificable con `AA=true`. | Algún NS devuelve `AA=false`, falla la consulta o falta información. |
| `open_recursion` | Comprueba `RA` en los NS que superaron la comprobación inicial de SOA/autoridad. | No hay riesgo detectado, todos los NS pertinentes son verificables y se evaluó al menos uno. | Se detecta `RA=true`, hay NS no verificables o no hay servidores evaluables. |
| `edns0_support` | Comprueba que cada NS pertinente devuelva una respuesta con OPT/EDNS0. | Todos son verificables y soportan EDNS0. | Alguno no soporta EDNS0, no se puede verificar o no hay servidores evaluables. |
| `tcp_support` | Comprueba una consulta SOA por TCP/53 para cada NS pertinente. | Todos son verificables y responden correctamente por TCP. | Alguno no soporta TCP, la comprobación no se puede verificar o no hay servidores evaluables. |

En recursividad, EDNS0 y TCP, los NS que no superan la comprobación inicial de autoridad no reciben las consultas secundarias; se registran como `unverifiable_servers` con el motivo, por ejemplo `server_not_authoritative` o el error de consulta. Esto evita que se interprete una muestra parcial como un `ok`.

El payload de cada prueba conserva los resultados por servidor y los campos agregados. Por ejemplo, los diagnósticos de EDNS0 incluyen `edns0_validation`, `non_edns0_servers` y `unverifiable_servers`; los de TCP incluyen `tcp_support_validation`, `non_tcp_servers` y `unverifiable_servers`.

### Ejecutar el diagnóstico TCP manualmente

El diagnóstico `tcp_support` también se puede ejecutar bajo demanda con `cmd/tcp-check`, sin iniciar el colector ni conectarse a PostgreSQL. Si no se especifica un servidor, la herramienta descubre los NS del dominio usando el resolver UDP configurado y consulta cada uno por TCP/53:

```sh
go run ./cmd/tcp-check -domain niclabs.cl
```

Para consultar un nameserver puntual, usa `-server`. La opción `-resolver` cambia el resolver UDP usado para descubrir NS y `-timeout` configura el timeout de las consultas:

```sh
go run ./cmd/tcp-check -domain niclabs.cl -server ns1.niclabs.cl
go run ./cmd/tcp-check -domain niclabs.cl -resolver 8.8.8.8:53
go run ./cmd/tcp-check -domain niclabs.cl -timeout 4s
```

La salida JSON incluye `checks`, con el resultado observado por servidor, Rcode y latencia, además de `status` (`ok` o `warning`). `result` contiene el mismo payload de diagnóstico que se guarda en `domain_diagnostics`; ejecutar esta herramienta manualmente no escribe ni modifica datos en la base de datos.

### Interpretar la distribución SOA

`result` del diagnóstico `soa_serial_sync` incluye `total_servers`, `responsive_servers`, `unverifiable_servers`, `distinct_serial_count`, `frequencies`, `modal_serial`, `has_modal_tie`, `highest_serial`, `serial_order_ambiguous` y `out_of_sync_servers`.

- `modal_serial` es el serial que más NS reportó. Si varios seriales empatan, `has_modal_tie` es `true` y se escoge de forma determinista el mayor valor numérico como representante modal; esto no lo convierte en el serial más reciente.
- `highest_serial` se asigna solo cuando un único serial es posterior a todos los demás según la aritmética circular de RFC 1982. Si los valores no tienen un orden más reciente inequívoco, queda ausente y `serial_order_ambiguous` es `true`.
- `has_mismatch` indica que se observó más de un serial. `out_of_sync_servers` enumera los NS distintos del serial más reciente solo cuando dicho serial se pudo determinar. Si el orden es ambiguo, usa `frequencies` para ver la distribución; no se adjudica arbitrariamente quién está rezagado.
- Una distribución distinta de un solo serial demuestra que hubo seriales diferentes en el momento de la consulta. Por sí sola no demuestra cuál es la versión deseada, quién es el primario ni si el cambio es una propagación en curso. Para establecerlo hace falta información externa del rol/estado esperado de la zona. La diferencia numérica simple entre seriales tampoco representa necesariamente el rezago cuando hay wrap-around.

La tabla relacional sirve para consultar la frecuencia sin extraer el JSONB:

```sql
-- reemplaza 123 por tu run_id actual
SELECT domain_id, serial, frequency, servers, is_highest, is_modal
FROM soa_serial_frequencies
WHERE run_id = 123
ORDER BY domain_id, frequency DESC, serial DESC;
```

## Consultar resultados

Filtra por `run_id`: sin ese filtro se pueden mezclar dominios de varias corridas.

```sql
-- reemplaza 123 por tu run_id actual
SELECT domain_id, test_name, status, result
FROM domain_diagnostics
WHERE run_id = 123
ORDER BY domain_id, test_name;
```

Resumen de estados de una corrida:

```sql
-- reemplaza 123 por tu run_id actual
SELECT test_name, status, count(*) AS total
FROM domain_diagnostics
WHERE run_id = 123
GROUP BY test_name, status
ORDER BY test_name, status;
```

Ejemplo de extracción JSONB en PostgreSQL:

```sql
-- reemplaza 123 por tu run_id actual
SELECT d.name, dd.result -> 'unverifiable_servers' AS unverifiable_servers
FROM domain_diagnostics AS dd
JOIN domain AS d ON d.id = dd.domain_id
WHERE dd.run_id = 123
  AND dd.test_name = 'edns0_support'
  AND dd.status = 'warning';
```

Una corrida completa debería tener hasta seis filas en `domain_diagnostics` por dominio procesado, una por cada `test_name`. La distribución SOA se almacena aparte en `soa_serial_frequencies` y puede tener cero o más filas según cuántos seriales distintos respondieron. Para encontrar dominios sin alguno de los diagnósticos, compara el conjunto esperado de pruebas con sus filas para el mismo `run_id`.

## Integrar un diagnóstico nuevo

1. **Implementa el análisis** en `internal/analyzer`. Define tipos de entrada y resultado con campos exportados y etiquetas JSON estables (`json:"snake_case"`). Devuelve slices vacíos, no `nil`, cuando el resultado esperado sea `[]`.
2. **Define qué significa evaluable.** Separa “falló la prueba” de “no se pudo medirla”. Conserva errores y servidores no verificables en el payload; no conviertas una muestra vacía o parcial en un resultado saludable.
3. **Añade tests del analizador** para éxito completo, hallazgo, respuesta parcial, error/sin respuesta y entrada vacía cuando aplique.
4. **Integra la consulta y el guardado** en `collectSingleDomainInfo` de `dataCollector/dataCollector.go`. Deriva `ok`/`warning` de las condiciones explícitas del diagnóstico y persiste el resultado con `dbController.SaveDomainDiagnostic`.
5. **Registra el identificador** como constante `DiagnosticTest...` en `dbController/dbController.go`. Usa uno estable y único, y los estados `DiagnosticStatusOK`, `DiagnosticStatusWarning` o `DiagnosticStatusError`.
6. **Prueba los paquetes afectados** y verifica que para un `run_id` nuevo se escriba una fila por dominio y prueba. No hace falta `ALTER TABLE` ni una migración SQL para añadir el nuevo `test_name`; si el diagnóstico necesita datos relacionales adicionales, define y crea una tabla aparte como `soa_serial_frequencies`.

Ejemplo de guardado:

```go
diagnosis := analyzer.ValidateNewCheck(results)
status := dbController.DiagnosticStatusOK
if !diagnosis.Passed || len(diagnosis.UnverifiableServers) > 0 {
    status = dbController.DiagnosticStatusWarning
}
dbController.SaveDomainDiagnostic(
    runID, domainID, dbController.DiagnosticTestNewCheck, status, diagnosis, db,
)
```

Adapta la condición `Passed` al criterio real de la prueba; no copies el ejemplo como una regla universal.
