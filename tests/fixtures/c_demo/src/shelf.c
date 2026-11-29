#include "shelf.h"
#include <string.h>

void shelf_init(shelf_t *s)
{
    s->count = 0;
}

int shelf_add(shelf_t *s, const char *title)
{
    if (title == NULL || title[0] == '\0') {
        return -1;
    }
    if (s->count >= sizeof(s->titles) / sizeof(s->titles[0])) {
        return -2;
    }
    s->titles[s->count++] = title;
    return 0;
}

size_t shelf_count(const shelf_t *s)
{
    return s->count;
}

void shelf_sort(shelf_t *s)
{
    for (size_t i = 1; i < s->count; i++) {
        const char *key = s->titles[i];
        size_t j = i;
        while (j > 0 && strcmp(s->titles[j - 1], key) > 0) {
            s->titles[j] = s->titles[j - 1];
            j--;
        }
        s->titles[j] = key;
    }
}
