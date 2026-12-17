# Menos cruces entre JavaScript y Rust

Cada llamada de JavaScript a Rust cuesta algo fijo (entrar y salir de N-API,
convertir argumentos, copiar buffers). Con pocos bytes por llamada, ese costo
fijo pesa más que el trabajo real. Estas APIs juntan en una sola llamada lo que
antes eran varias.

## WireSocket: una llamada por mensaje del WebSocket

`WireSocket` guarda el estado del transporte Noise (las dos claves y sus
contadores) y el búfer de frames incompletos.

```js
const { WireSocket } = require('@skidy89/signal')

// Si el handshake se hizo en JS, con las claves que deja Baileys:
const wire = WireSocket.fromKeys(encKey, decKey)
// Si el handshake se hizo con NoiseXxHandshake de esta librería:
// const wire = handshake.finishSocket()

ws.on('message', (data) => {
  for (const node of wire.receive(data)) {
    // node = { tag, attrs, content } con la misma forma que BinaryNode de Baileys
  }
})

ws.send(wire.send({ tag: 'presence', attrs: { type: 'available' } }))
```

| Método | Qué hace |
| --- | --- |
| `WireSocket.fromKeys(encKey, decKey)` | Crea el socket con claves de 32 bytes. |
| `receive(chunk)` | Junta frames, descifra, descomprime y decodifica. Devuelve un arreglo de nodos (puede estar vacío si el frame no ha llegado completo). |
| `receiveRaw(chunk)` | Igual, pero devuelve los bytes del nodo sin decodificar, para usar tu propio decoder. |
| `send(node)` | Codifica, cifra y pone la cabecera de 3 bytes. Devuelve lo que mandas al WebSocket. |
| `sendRaw(packed)` | Cifra y pone la cabecera a bytes ya codificados (con el byte de formato al inicio, como los deja `encodeBinaryNode` de Baileys). |
| `buffered` | Bytes de un frame incompleto que esperan el siguiente `receive`. |

Notas:

- Si un frame no se puede descifrar, `receive` lanza un error y el socket queda
  inservible: los contadores ya no coinciden con el servidor, así que hay que
  reconectar.
- Los atributos `undefined` o `null` se omiten y los números se convierten en
  texto, igual que en Baileys.
- Para enviar, `send(node)` es lo más cómodo. Si ya tienes un encoder en JS que
  te funciona rápido, `sendRaw(encodeBinaryNode(node))` es todavía más rápido
  en Bun, porque leer un objeto de JS campo por campo desde Rust cuesta.

## Descifrar mensajes de Signal en lote

`sessionDecryptWhisperBatchAsync` y `groupDecryptBatchAsync` reciben varias
sesiones de una vez. Cada entrada es un registro y sus mensajes **en orden**.
Las entradas se descifran en paralelo entre sí; los mensajes de una misma
entrada, uno tras otro.

```js
const out = await sessionDecryptWhisperBatchAsync([
  { record: recordDeAna, msgs: [msg1, msg2] },
  { record: recordDeLuis, msgs: [msg3] },
], ourIdentityPub)

for (const { results, newRecord } of out) {
  // results[i] = { plaintext } o { error }, en el mismo orden que msgs
  // newRecord existe solo si al menos un mensaje se descifró; guárdalo
}
```

- Todos los mensajes de una misma sesión van en la misma entrada. Si los
  repartes en dos entradas, cada una parte del mismo registro y una de las dos
  pierde el avance.
- Un mensaje que falla no detiene a los demás de su entrada.
- Solo cubre mensajes `msg` (whisper). Los `pkmsg` siguen yendo uno por uno,
  porque crean la sesión.
