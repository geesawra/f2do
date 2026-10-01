// Excerpt from TestProcessSequenceFailureIsFramed.
// Setup and request-construction error checks omitted.
payload := bytes.Repeat([]byte{0x42}, InitPacketSize+1)
request, err := EncodeMessage(cid, CommandCBOR, payload)
Do(a.Process(request[0]))(t)
badContinuation := append([]byte(nil), request[1]...)
badContinuation[4] = 1 // First continuation must have sequence 0.
response := Do(a.Process(badContinuation))(t)
assertHIDError(t, response, cid, ErrInvalidSeq)
