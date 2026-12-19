# funpipe

funpipe carries many TCP or Unix-socket streams over one stdin/stdout
byte stream, usually carried by ssh.

A client opens streams, each naming a destination. The server, usually
run as OpenSSH's `ForceCommand`, dials each named destination and
multiplexes the streams over its stdin and stdout.
[mews](https://github.com/ubicloud/mews) reaches BMCs this way, with
many HTTPS and WebSocket streams over one session.

## Why not ssh port forwarding?

The SSH protocol has a port forwarding feature, called `direct-tcpip`.
Most know it through the `-L` option of the OpenSSH client. So why
implement something similar as a subprocess? A subprocess gives
flexibility that is otherwise impossible without an invasive change to
OpenSSH. For example:

- **Namespace pivots.** OpenSSH's forked processes inherit the parent's
  network namespace. With `sudo`, `sudoers`, wrapper scripts or
  `nsenter`, `funpipe` can run in a different namespace, and file
  descriptor inheritance carries the session across.
- **Restricted Unix sockets.** OpenSSH's `permitopen` takes
  `host:port` only. Unix socket paths are not accepted, so one must
  make sure that no Unix socket the user can reach is dangerous.
  `funpipe` has an allow list that names each Unix socket path it
  admits.
- **Programmable admission and logging.** The servers are small enough
  to copy and modify, or to extend with hooks. Without touching
  OpenSSH, you can write simple but powerful admission control, or link
  any library into it.
- **Resource limits.** As a subprocess, funpipe can run under
  `systemd-run --pipe` and take its resource limits. Useful options
  include `MemoryMax=`, `TasksMax=`, `CapabilityBoundingSet=`,
  `IPAddressAllow=`, `IPAddressDeny=`, `RestrictAddressFamilies=` and
  `InaccessiblePaths=`.

## The pieces

|                                        | Go                                   | Python          | Ruby          |
|----------------------------------------|--------------------------------------|-----------------|---------------|
| Server                                 | `go/cmd/funpipe`, `go/server`        | `python/server` |               |
| Client                                 | `go/client`                          |                 | `ruby/client` |
| Allow list                             | `-allow`                             |                 |               |
| Unix-socket destinations               | yes, when admitted                   |                 |               |
| Admission and logging hook             | `server.Hook`; `-log` in the command |                 |               |
| One stream, for a `ProxyCommand`       | `go/cmd/funpipe`, `Server.Splice`    |                 |               |
| Passing a session (`-pass`, `-listen`) | `go/cmd/funpipe`                     |                 |               |

## The command

Give funpipe as a key's forced command in `authorized_keys`:

```
restrict,command="/usr/local/bin/funpipe -allow /etc/funpipe/allow" sk-ecdsa-sha2-nistp384@openssh.com AAAA...
```

- `-allow FILE` admits only the destinations in FILE, one `NET PORT` or
  socket path a line. Without it, funpipe admits *every* TCP destination
  and *no* Unix socket.
- `-log FILE` logs to FILE instead of to syslog.

### Passing a session over a Unix socket

Sometimes, inheriting a file descriptor is not enough to get the pipe
where it is most useful. A common case is a two-container system, with
OpenSSH in one container and the `funpipe` server in another.

`-pass` and `-listen` are for this. In the container with sshd, the
forced command passes the session's stdin and stdout over a Unix socket
in a directory that both containers mount:

```
restrict,command="/usr/local/bin/funpipe -pass /run/funpipe/.sock" sk-ecdsa-sha2-nistp384@openssh.com AAAA...
```

In the other container, a listener serves each session passed to it,
with its own allow list and log:

```
funpipe -listen /run/funpipe/.sock -allow /etc/funpipe/allow
```

The listener checks the passing process's uid with `SO_PEERCRED`. By
default it accepts only the uid that it runs as, and it creates the
socket with mode `0600`.

Both defaults are inconvenient across containers, but they are secure:
you must opt in to relax access in either dimension. So, to use this
mode for its intended purpose, be prepared to pass some combination of
these flags:

- `-mode MODE` sets the socket's mode, such as 0660 or 0666.
- `-uid UID` accepts another user's uid instead of the current one.
- `-any-uid` turns the uid check off, so the socket's mode and directory
  alone perform access control.

The uid check needs `SO_PEERCRED`, so on platforms other than Linux,
`-listen` refuses every session unless `-any-uid` is given.

Examples, each with the passing side (a line in the ssh user's
`authorized_keys`) and the listening side:

- **One user, from a listener that runs as another.** Set a relaxed
  mode and screen for the uid. In the `authorized_keys` of alice,
  uid 1001:

  ```
  restrict,command="/usr/local/bin/funpipe -pass /run/funpipe/.sock" sk-ecdsa-sha2-nistp384@openssh.com AAAA...
  ```

  And run as another user, such as `relay`:

  ```
  funpipe -listen /run/funpipe/.sock -mode 0666 -uid 1001 -allow /etc/funpipe/allow
  ```

- **A group of users.** Turn the uid check off, and let the group decide.
  Make the socket's directory group-owned and setgid (mode 2750), so that
  the socket takes the directory's group:

  ```
  install -d -o relay -g funpipe -m 2750 /run/funpipe
  ```

  In the `authorized_keys` of each user in the group `funpipe`:

  ```
  restrict,command="/usr/local/bin/funpipe -pass /run/funpipe/.sock" sk-ecdsa-sha2-nistp384@openssh.com AAAA...
  ```

  And run as `relay`:

  ```
  funpipe -listen /run/funpipe/.sock -mode 0660 -any-uid -allow /etc/funpipe/allow
  ```

- **The same user on both sides.** This is mostly for demonstration,
  since one user can serve the session on stdin and stdout, without
  `-pass` and `-listen`. The defaults are enough. In alice's
  `authorized_keys`:

  ```
  restrict,command="/usr/local/bin/funpipe -pass /run/funpipe/.sock" sk-ecdsa-sha2-nistp384@openssh.com AAAA...
  ```

  And run as alice:

  ```
  funpipe -listen /run/funpipe/.sock -allow /etc/funpipe/allow
  ```

A refused session ends with `funpipe: uid not admitted` on the client's
stderr. The listener logs the refusal, with the peer's uid and the uid
that it admits.

## Implicit `ProxyCommand` support

`funpipe` has a pragmatic auto-detection of when it is run under an
OpenSSH `ProxyCommand`: if the `SSH_ORIGINAL_COMMAND` environment
variable names a destination, it works much like `nc`, and does not
multiplex. However, it still implements all other features (e.g.
`-allow`, `-log`, `-pass` and `-listen`) in much the same way.

This lets one key serve both funpipe-aware software, such as
[mews](https://github.com/ubicloud/mews), and regular OpenSSH, with a
`ProxyCommand` in `ssh_config`:

```
Host bmc
  HostName 10.0.0.5
  User admin
  ProxyCommand ssh -T bastion %h %p
```

Then the usual tools reach the host through the bastion:

```
ssh bmc
scp firmware.bin bmc:/tmp/
rsync -a configs/ bmc:configs/
```

Without an entry in `ssh_config`, give the `ProxyCommand` on the
command line:

```
ssh -o 'ProxyCommand=ssh -T bastion %h %p' admin@10.0.0.5
scp -o 'ProxyCommand=ssh -T bastion %h %p' firmware.bin admin@10.0.0.5:/tmp/
rsync -a -e "ssh -o 'ProxyCommand=ssh -T bastion %h %p'" configs/ admin@10.0.0.5:configs/
```

OpenSSH's jump hosts (`ssh -J`, `ProxyJump`) do not work, since they
use the SSH protocol's port forwarding, `direct-tcpip`.

## Building

To build for another machine, such as an ARMv7 appliance:

```
cd go && CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags '-s -w' ./cmd/funpipe
```

## The protocol

Each frame has an 8-byte header, big-endian, and a payload.

```
 0        1        2                          6                8
+--------+--------+--------------------------+----------------+------------
|  kind  | flags  |          stream          |     length     |  payload
|   u8   |   u8   |           u32            |      u16       |  length bytes
+--------+--------+--------------------------+----------------+------------
```

| kind     | payload                                                       |
|----------|---------------------------------------------------------------|
| OPEN (0) | the destination: `host port`, split at the last space, or, for the Go server, a Unix socket's absolute path |
| DATA (1) | bytes; flag FIN (1) closes the stream                         |
| WIN (2)  | a u32 of credit                                               |

Both sides of `funpipe` implement credit-based flow control, which
limits each stream's backlog to 256 KiB outstanding.
