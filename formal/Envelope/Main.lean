-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 Crystal Warden Supply Chain Labs LLC
import Envelope.Codec
/-!
# The envelope oracle

`envelope-oracle` reads lines `STATE | STEP` on standard input and prints `OUT | STATE` for each, the answer of
`Envelope.step` at the instance of `Envelope.Codec` (formal/diff/envelope_diff.py drives it).
-/

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let text := line.trimAsciiEnd.toString
  if !text.isEmpty then
    stdout.putStrLn (Envelope.Codec.answer text)
    stdout.flush
  loop stdin stdout

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  loop stdin stdout
  stdout.flush
