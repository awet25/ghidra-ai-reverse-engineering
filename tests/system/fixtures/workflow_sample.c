/* Analysis fixture only. The tests compile this file but never execute it. */
#if defined(_WIN32)
#define EXPORTED __declspec(dllexport)
#else
#define EXPORTED
#endif
#define NOINLINE __attribute__((noinline))

/* Ground truth: an unchecked caller-controlled index can write outside four slots. */
EXPORTED NOINLINE int slot_write(unsigned int index, int value) {
    volatile int slots[4] = {0, 0, 0, 0};
    slots[index] = value;
    return slots[0];
}

/* Ground truth: the unsigned index is checked before every indexed access. */
EXPORTED NOINLINE int guarded_write(unsigned int index, int value) {
    volatile int slots[4] = {0, 0, 0, 0};
    if (index >= 4) {
        return -1;
    }
    slots[index] = value;
    return slots[index];
}

EXPORTED NOINLINE int delegate_write(unsigned int index, int value) {
    return slot_write(index, value);
}

EXPORTED NOINLINE int unrelated_leaf(int value) {
    return value & 255;
}

int main(void) {
    return guarded_write(0, 7);
}
