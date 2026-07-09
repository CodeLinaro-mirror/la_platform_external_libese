# Keymaster & KeyMint Heap Management: The Flyweight Memory Paradigm

This document details the **Flyweight Memory Paradigm** used within AOSP
Keymaster and KeyMint JavaCard applets. This memory architecture enforces zero
runtime object allocation in persistent NVM while retaining object-oriented
access and type safety.

## 1. NVM Constraints & The Transient RAM Heap

The JavaCard JCRE environment does not support dynamic runtime garbage
collection for NVM. Using standard Java object instantiation (`new MyObject()`)
inside transaction cycles permanently exhausts NVM storage and damages the
applet.

To prevent memory exhaustion, the applet pre-allocates operational memory into a
single contiguous byte array representing the working heap.

*   **Transient RAM Storage**: The heap array is allocated as transient RAM
    (`JCSystem.makeTransientByteArray` with `CLEAR_ON_RESET`). **This memory
    does not occupy NVM.** Production cryptographic keys and long-term
    certificates persist in NVM, but all working buffers, request parameters,
    and transient data dictionary elements reside in this transient RAM heap.

## 2. Transient RAM Allocation & Reclamation Mechanics

The transient RAM heap is a single, shared byte array managed by
`KMRepository.java`. It employs two opposing stack pointers inside a single
buffer to maximize memory efficiency:

```
     Javacard Contiguous RAM Heap (heap[0..10000])

     Offset 0
     ┌──────────────────────────────┐
     │ Forward Heap Allocations     │
     ├──────────────────────────────┤ ◄── heapIndex (Moves ▼ to 10000)
     │                              │
     │ Free/Unallocated Space       │
     │                              │
     ├──────────────────────────────┤ ◄── reclaimIndex (Moves ▲ to 0)
     │ Backward Reclaimable Alloc   │
     └──────────────────────────────┘
     Offset 10000 (HEAP_SIZE)
```

### Forward Allocations (`heapIndex`)

*   **Start Offset**: Starts at offset `0`.

*   **Growth**: Moves downward towards `10000` (`heapIndex[0] += length`).

*   **Usage & Reclamation**: Allocates standard working elements for the entire
    APDU transaction. Blocks cannot be freed individually; the entire space
    resets at applet selection cycles.

### Backward Reclaimable Allocations (`reclaimIndex`)

*   **Start Offset**: Starts at offset `10000`.

*   **Growth**: Moves upward towards `0` (`reclaimIndex[0] -= length`).

*   **Usage & Reclamation**: Allocates short-lived, temporary working buffers.
    Must be explicitly reclaimed in full immediately after use (typically within
    the same function scope) by calling `reclaimMemory()`.

### Memory Lifecycle Rules

The transient RAM heap is strictly limited to 10 KB (defined as `HEAP_SIZE =
10000` bytes in `KMRepository.java`). Because this limit is physically
constrained by the Secure Element hardware, developers must not simply increase
the heap size when adding new features or processing larger payloads. Instead,
you must actively reuse memory.

The dual-pointer stack architecture provides three primary mechanisms to safely
reuse memory and stay within the 10 KB boundary:

1.  **Strict LIFO Reclamation**: Reclaimable memory allocated via `reclaimIndex`
    must be freed in strict LIFO order. Calling `reclaimMemory(length)`
    increments `reclaimIndex` back towards `10000`. If an execution block
    allocates multiple temporary buffers (e.g., Buffer A, then Buffer B), the
    code must reclaim them in reverse order (reclaim Buffer B, then Buffer A).
    Reclaiming blocks out of order shifts the pointer incorrectly and corrupts
    active memory segments.

2.  **In-Place Truncation (`reduceLength`)**: Forward heap allocations are fixed
    at allocation time. If an operational buffer contains unused trailing space
    (e.g., decryption plaintext output is smaller than the allocated block), the
    applet calls `reduceLength(newLen)`. This truncates the metadata header
    length in place. Unused trailing bytes become dead padding; they are not
    reclaimed, which prevents heap fragmentation.

3.  **Stack State Snapping (`setHeapIndex`)**: For operations requiring complex
    intermediate allocations, the applet records the current `heapIndex` state
    before execution. Upon completion, the applet saves the final calculation
    outputs elsewhere and invokes `setHeapIndex(offset)` to snap the forward
    pointer back, bulk-reclaiming all intermediate allocations in a single step.

## 3. Flyweight Prototypes

To eliminate object instantiation overhead, `KMType` implements the Flyweight
pattern. It defines a single static Java object instance of each data class (the
`prototype`) that acts as a stateless, sliding proxy across the raw heap array.

Instead of storing variables inside object fields, type accessor methods
dynamically look up their active heap coordinate from the global `instanceTable`
array.

```
             Flyweight Proxy Execution Architecture
             ──────────────────────────────────────

 1. Offset Address (ptr) ──► Passed to static cast(ptr) method
                                    │
                                    ▼
 2. proto(ptr)           ──► Slides focus by registering:
                             KMType.instanceTable[SUBCLASS] = ptr
                                    │
                                    ▼
 3. Accessor Execution   ──► Executes `myInt.getShort()`
                             Prototype reads raw bytes:
                             heap[ instanceTable[SUBCLASS] + HEADER ]
```

*   **Factory `instance(...)` Methods**: Allocate raw bytes in the heap buffer
    and return a `short` pointer offset (`ptr`) indicating the memory address.
    They do not instantiate Java objects.

*   **Singleton `prototype`**: A static class instance (e.g., `private static
    KMInteger prototype;`) maintained permanently in NVM.

*   **`cast(short ptr)` Method**: Performs structural type verification at the
    heap address `ptr`, updates `instanceTable` to aim the prototype at the new
    offset, and returns the singleton prototype as the working handle.

*   **Proxy Accessors**: Subclass instance methods (e.g., `length()`,
    `getShort()`) that retrieve the active memory address from `instanceTable`
    and perform calculations directly on the raw heap bytes.

## 4. Coding Conventions & Memory Best Practices

When maintaining or extending custom data types within this runtime, developers
must follow three objective conventions:

### Zero Object Instantiation

Do not instantiate objects using `new` during command lifecycles. Always invoke
static factory allocation methods:

*   *Non-Compliant*: `KMInteger myInt = new KMInteger(value);`

*   *Compliant*: `short myIntPtr = KMInteger.uint_16(value);`

### Read Exclusively via Prototypes

Do not parse raw heap array bytes manually in business logic. Always pass the
memory pointer to the corresponding type's `cast()` method to let the targeted
prototype evaluate the underlying structure safely.

### Prevent Singleton Variable Clashes

Because type prototypes are singletons, executing `cast()` immediately reassigns
the global active pointer in `instanceTable` for that specific class. If a
method casts pointer `ptrA` to `KMInteger` and subsequently casts pointer `ptrB`
to `KMInteger`, any subsequent calls on the `ptrA` variable will operate on
`ptrB` because the underlying singleton's focus moved.

When comparing or processing multiple instances of the same custom type, execute
accessors immediately after casting, or extract working values into local
temporary variables.

#### The Nested Cast Trap (Method Chaining Bug)

A common and dangerous manifestation of this clash occurs during nested method
calls of the **same type**. You must **never** nest a `cast()` call inside the
arguments of a method called on the same type.

*   **Non-Compliant (Buggy)**:

    ```java
    // This will corrupt arr2 and fail to update arr1!
    KMArray.cast(arr1).add(index, KMArray.cast(arr2).get(index2));
    ```

    *Why it fails*: Java evaluates arguments before invoking the method. The
    nested `KMArray.cast(arr2)` reassigns the shared `KMArray` singleton to
    `arr2` before `add()` is called, causing `add()` to execute on `arr2`
    instead of `arr1`.

*   **Compliant (Safe)**: Use local variables to break the chain and store
    intermediate values:

    ```java
    short value = KMArray.cast(arr2).get(index2); // Reassigns singleton to arr2
    KMArray.cast(arr1).add(index, value);         // Reassigns singleton back to arr1 safely
    ```

*   **Note on Cross-Type Nesting**: Nesting different types is safe because they
    use separate slots in `instanceTable`:

    ```java
    // SAFE: KMArray and KMInteger do not share the same singleton slot
    KMArray.cast(arr1).add(index, KMInteger.cast(intPtr).getVal());
    ```
