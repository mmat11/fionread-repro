# fionread-repro

`ioctl(FIONREAD)` always returns 0 for a TCP socket sitting in a BPF
sockmap/sockhash without a verdict program, while `read()` returns data.

Introduced by kernel commit 929e30f93125 ("bpf, sockmap: Fix FIONREAD for
sockmap"). Present in 6.6.128+, 6.12.75+, 6.18.14+ and mainline.

## Run

```
cc -O2 -o fionread fionread.c -lbpf
sudo ./fionread
```

Affected kernel:

```
pre-insert     FIONREAD=4096 (expect 4096) OK
in-sockhash    FIONREAD=0 (expect 4096) BROKEN
post-delete    FIONREAD=4096 (expect 4096) OK
```

Unaffected kernel: all three stages report OK.
