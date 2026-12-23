# ADR-0100: The client's secrets at rest are sealed by the hardware store

- Status: accepted
- Date: 2026-12-23
- Deciders: the operator
- Builds on: ADR-0085 (machine recovery authentication)

## Context

On a Mac the enrolled machine's private key is made in the Secure Enclave
and cannot be copied off the machine. Two files in the same folder could
still be copied:

- **The device proof.** ADR-0085 says what it is worth: a stolen recovery
  key can obtain traffic certificates for the installation until it is
  revoked. It needs no other file to do so. So the folder, copied, was worth
  the same as before the machine key moved.
- **The proxy CA's key.** With it, a certificate can be made that the
  machine's own sessions trust.

Neither can move into the Enclave as a key. The device proof is an Ed25519
key, which the Enclave does not hold, and its public half is pinned at the
core: ADR-0085 allows no replacement without a fresh enrolment. Replacing
the proxy CA ends the model traffic of every running session until it is
restarted.

## Decision

Where there is a hardware key store, the client service keeps both files
sealed by a key that store holds.

1. **A sealing key of its own.** It is a second key in the store, made like
   the machine key: in no keychain, usable with no user presence, never on
   another device. `seal.se` is the store's handle to it. It is not the
   machine key, which a re-enrolment replaces.
2. **Sealed means encrypted to that key.** A file is sealed to the key's
   public half; only the store opens it. A sealed file is one PEM block. A
   file that is not one is read as before.
3. **The same secrets, not new ones.** Sealing changes how a secret is
   stored, never the secret. The device proof stays the one pinned at the
   core; the proxy CA stays the one sessions trust.
4. **The service seals at start**, so an enrolled machine moves by itself. A
   new enrolment writes the device proof sealed. Nothing is written that was
   not first opened again and found equal.
5. **Sealing is never why the service does not start.** A store that refuses
   leaves the plain file in use and the log says so.
6. **A sealed file that does not open here.**
   - The device proof: recovery is refused, naming account-owner recovery.
     The proof does not travel, which is the point.
   - The proxy CA: a new one is made, and the log says to restart running
     sessions. It is the machine's own CA and nothing else trusts it.
7. **No hardware store, no change.** Linux, and a macOS build without cgo,
   keep private files.

The client's status says whether both are sealed (`secrets_sealed`).

## Consequences

- The folder copied off a Mac, from the disk or from a backup made after
  sealing, opens nothing on another machine.
- **Still open, by choice:** a program running as the same user on the same
  machine can ask the store to open a sealed file, as it can ask it to sign.
  The service runs unattended, so the store asks for no user presence.
- **Still open:** a backup made before sealing holds the plain files. A
  fresh enrolment replaces the device proof. On a flash disk the plain
  file's old blocks may outlive its replacement.
- A machine restored onto other hardware must be enrolled again.
- A build without the store's code cannot open what was sealed: it refuses
  recovery and makes a new proxy CA, as for another machine.

## Tests

CLI-061 (PROPOSED): the service seals both files and still uses them; a
restart leaves them; a new enrolment writes the proof sealed; another
machine opens neither; no store, or a store that refuses, leaves private
files; `connect` leaves a sealed proxy CA alone; the Secure Enclave seals,
opens from the handle alone, and refuses another key and a changed file.
