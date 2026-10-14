// Excerpt from TestProcessSequenceFailureIsFramed.
// Setup and Go error checks omitted for brevity.
payload := bytes.Repeat([]byte{0x42}, InitPacketSize+1)
request, _ := EncodeMessage(cid, CommandCBOR, payload)
_, _ = a.Process(request[0])

badContinuation := append([]byte(nil), request[1]...)
badContinuation[4] = 1 // First continuation must have sequence 0.
response, _ := a.Process(badContinuation)
assertHIDError(t, response, cid, ErrInvalidSeq)
