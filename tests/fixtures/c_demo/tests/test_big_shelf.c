#include <time.h>
#include "shelf.h"
#include "check.h"
/* Perf: sorting a full shelf 20,000 times stays under one second. */
int main(void)
{
    static const char *names[] = {"Zola", "Yeats", "Xenophon", "Woolf", "Verne", "Updike", "Tolstoy", "Shelley"};
    clock_t start = clock();
    for (int r = 0; r < 20000; r++) {
        shelf_t s;
        shelf_init(&s);
        for (int i = 0; i < 64; i++) {
            shelf_add(&s, names[(i * 5 + r) % 8]);
        }
        shelf_sort(&s);
    }
    double secs = (double)(clock() - start) / CLOCKS_PER_SEC;
    fprintf(stderr, "sorted 20000 shelves in %.3fs\n", secs);
    CHECK(secs < 1.0);
    return 0;
}
