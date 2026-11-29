#ifndef SHELF_H
#define SHELF_H
#include <stddef.h>

typedef struct {
    const char *titles[64];
    size_t count;
} shelf_t;

void shelf_init(shelf_t *s);
int shelf_add(shelf_t *s, const char *title);
size_t shelf_count(const shelf_t *s);
void shelf_sort(shelf_t *s);
#endif
