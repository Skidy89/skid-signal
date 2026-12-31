const lib = require('../native')

// The group-call code in Baileys (`packGroupCallNode`) builds this JSON shape.
const asSerde = (node) => ({
  tag: node.tag,
  attrs: Object.entries(node.attrs).map(([k, v]) => [k, { String: v }]),
  content: Array.isArray(node.content)
    ? { Nodes: node.content.map(asSerde) }
    : node.content instanceof Uint8Array
      ? { Bytes: Array.from(node.content) }
      : typeof node.content === 'string'
        ? { String: node.content }
        : null,
})

const ack = {
  tag: 'ack',
  attrs: { class: 'call', id: 'ABC123', from: 's.whatsapp.net' },
  content: [
    { tag: 'group_info', attrs: { media: 'audio' }, content: [{ tag: 'participant', attrs: { jid: '1234@lid' } }] },
    { tag: 'relay', attrs: {}, content: Buffer.from([1, 2, 3, 250]) },
    { tag: 'note', attrs: {}, content: 'hola' },
  ],
}

test('a BinaryNode object and the serde JSON give the same bytes', () => {
  const fromObject = lib.binaryMarshalPackedNode(ack)
  const fromJson = lib.binaryMarshalPackedNode(JSON.stringify(asSerde(ack)))
  expect(Buffer.compare(fromObject, fromJson)).toBe(0)
})

test('binaryUnmarshalPackedNode reads back the serde JSON shape', () => {
  const back = JSON.parse(lib.binaryUnmarshalPackedNode(lib.binaryMarshalPackedNode(ack)))
  expect(back.tag).toBe('ack')
  const attrs = Object.fromEntries(back.attrs.map(([k, v]) => [k, v.String]))
  expect(attrs).toMatchObject({ class: 'call', id: 'ABC123' })
  const [info, relay, note] = back.content.Nodes
  expect(info.content.Nodes[0].tag).toBe('participant')
  expect(relay.content.Bytes).toEqual([1, 2, 3, 250])
  // the wire format has no string type for content: text comes back as bytes
  expect(Buffer.from(note.content.Bytes).toString()).toBe('hola')
  // and the decoded JSON encodes to the same bytes again
  const again = lib.binaryMarshalPackedNode(JSON.stringify(back))
  expect(Buffer.compare(again, lib.binaryMarshalPackedNode(ack))).toBe(0)
})

test('GroupSession reads the packed bytes', () => {
  const session = new lib.GroupSession('00aabbccddeeff00112233445566778899', '1111@lid', '2222@lid')
  // not a group-call ack, so it is rejected by the parser, not by the decoder
  expect(() => session.applyAck(lib.binaryMarshalPackedNode(ack))).toThrow(/snapshot|group|ack/i)
  expect(() => session.applyAck(Buffer.from([0, 255, 255]))).toThrow()
})

test('bad input throws instead of crashing', () => {
  expect(() => lib.binaryMarshalPackedNode('{')).toThrow()
  expect(() => lib.binaryMarshalPackedNode(JSON.stringify({ attrs: [] }))).toThrow(/tag/)
  expect(() => lib.binaryMarshalPackedNode(JSON.stringify({ tag: 'x', content: { Bytes: [256] } }))).toThrow(/Bytes/)
  expect(() => lib.binaryMarshalPackedNode({ tag: 1 })).toThrow(/tag/)
  expect(() => lib.binaryUnmarshalPackedNode(Buffer.from([0]))).toThrow()
})
