# 0142. Only the home holds the storage for the copies elsewhere

- **Status:** Accepted (changes how ADR 0007, 0036 and 0047 reach the storage)
- **Date:** 2027-01-02

## Context

Copies elsewhere (ADR 0007) are made where the data is: a server encrypts a backup with `age` and sends it to the
storage, an S3 bucket or an SFTP server. For that, each request to an agent carried the storage's address with its
password, and a request to read a copy also carried the recovery key.

Both are the whole installation's. The password opens every project's backups, and Servera's own, for deleting; the
recovery key opens them for reading, and with Servera's own backup every project's variables. The
[security model](../architecture/security.md) says that a worker node is trusted with the workloads placed on it and must
not reach other nodes' secrets. So a server somebody takes over must not have been given these two.

## Decision

**The storage's password and the recovery key stay on the home**, with the control plane and the agent beside it. Any
other server reaches the storage through the home, with a grant that comes with its request.

1. **A grant names files.** It is for one server, for the files of that one request, in the directions the request
   needs: a backup may write its one copy, a restore may read the copies it restores from, and a database may write to
   the folder of its own log, and list and tidy that one by its recovery window. The home keeps grants in memory; one
   ends with its request.
2. **The server encrypts what it sends**, to the installation's public key, as before. The home passes it on and reads
   none of it. A file goes in parts of 8 MB, as a proxy in front of the home may limit the size of a request, and the
   storage has it only once the last part came.
3. **What a server reads is encrypted anew.** The home opens the copy and encrypts it on the fly to a key made for that
   one grant. The recovery key goes nowhere, and a way home without HTTPS shows nothing.
4. **The grant signs each call and is never sent.** Whoever listens on the way can neither use it nor repeat a call
   for another file.
5. **The home deletes copies itself.** No server is asked to, except for a database's own log.
6. **An older agent gets nothing.** Until a server is updated, its backups go on and stay on it; their copies wait, with
   the reason shown, and go out after the update. Sending it the password for one last time would undo the point.

On an installation of one server nothing changes: its agent is the one beside the home.

## Alternatives considered

- **Addresses signed in advance** (presigned S3 URLs). They need no bytes through the home, but SFTP has nothing like
  them, and the recovery key would still be needed on the server for reading.
- **An account of its own at the storage for each server.** Providers differ in what such an account can be limited to,
  and the person would have to make one per server.
- **A key pair for each server**, so that a server reads only its own copies. A database that moves, or is restored
  elsewhere, would need the other server's key, and the password would still be on every one.

## Consequences

- Copies of other servers now pass through the home: its bandwidth and traffic count for them. Encryption on the way
  out stays the work of the server that has the data.
- While the home is away no other server copies anything elsewhere. It could not before either: the home starts
  every copy.
- A server that was taken over can still do what its own work needs: read the copies it is asked to restore, and
  overwrite or delete the log of a database placed on it. A backup made earlier is out of its reach.
- **What a server was given before the update, it may have kept.** Who has reason not to trust one of them changes
  the storage's password, and the access to old copies with it. New copies are then out of its reach; whoever holds both
  the recovery key and an old copy can still read that one.
