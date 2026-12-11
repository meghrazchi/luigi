# Memory corruption

[← All categories](../README.md) · Part I — Low-level attacks · 14 attacks

Memory-corruption bugs arise in languages without automatic memory safety (chiefly C and
C++), where the program is responsible for respecting the size and lifetime of every
buffer. When those assumptions break, an attacker who controls the input can overwrite
memory the program did not intend to expose, and often convert that into control of
execution.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Stack buffer overflow](01-stack-buffer-overflow.md) | Critical | A stack buffer overflow occurs when attacker-controlled input is copied into a fixed-size stack buffer without a length check, overwriting the adjacent saved return address and redirecting execution on return. |
| [Heap overflow](02-heap-overflow.md) | Critical | A heap overflow writes past the end of a heap-allocated buffer, corrupting adjacent application objects or the allocator's own bookkeeping (chunk headers, free-list pointers). |
| [Use-after-free (UAF)](03-use-after-free-uaf.md) | Critical | A use-after-free happens when memory is freed but a stale pointer to it is later used; the allocator has since handed that slot to a different object, so the stale pointer reads or writes someone else's data. |
| [Double free](04-double-free.md) | High | A double free releases the same allocation twice, corrupting the allocator's free list so that a later allocation returns a pointer into memory the attacker controls. |
| [Format string](05-format-string.md) | High | A format-string bug passes untrusted input as the format argument to a `printf`-family function. |
| [Integer overflow / underflow](06-integer-overflow-underflow.md) | High | An integer overflow occurs when an arithmetic result exceeds its type's range and wraps around. |
| [Off-by-one / null-byte overflow](07-off-by-one-null-byte-overflow.md) | High | An off-by-one bug writes a single element past a buffer because a loop or length calculation is wrong by one. |
| [Type confusion](08-type-confusion.md) | Critical | Type confusion treats a region of memory as one type when it is actually another, usually after an unchecked cast or a misused union; a field that is an integer in one layout is a pointer in the other, so an attacker-supplied object of the wrong type turns a controlled value into a pointer. |
| [Out-of-bounds read](09-out-of-bounds-read.md) | High | An out-of-bounds read returns adjacent memory to the attacker because an index or length is attacker-influenced and unchecked — the engine of most information leaks, as Heartbleed showed by returning up to 64 KB of adjacent server memory per request. |
| [Uninitialized memory use](10-uninitialized-memory-use.md) | High | Uninitialized memory use reads a variable or buffer before it is assigned, so it holds stale data left by a previous occupant; an attacker arranges for a useful pointer or secret to have been left there. |
| [Null pointer dereference](11-null-pointer-dereference.md) | Medium | A null pointer dereference happens when code reads, writes or calls through a pointer that is null, usually because an allocation, lookup or parse failed and the error path was not handled. |
| [Stack clash](12-stack-clash.md) | High | Stack clash is a class of bugs where the stack grows so far, or jumps so far in one step, that it skips over the guard page and lands in another memory region such as the heap or a mapped library. |
| [Memory leak and resource leak](13-memory-leak-and-resource-leak.md) | Medium | A memory or resource leak happens when a program acquires memory, file descriptors, sockets, handles, threads or database connections and fails to release them when they are no longer needed. |
| [Heap spraying](14-heap-spraying.md) | High | Heap spraying is an exploitation-support technique in which attacker-controlled content (usually script in a browser, document reader or other scriptable host) fills large parts of the heap with copies of the same data, so that a separate memory-corruption bug is more likely to land on attacker-chosen bytes at a predictable address. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
