#include <string.h>
#include "shelf.h"
#include "check.h"
int main(void)
{
    shelf_t s;
    shelf_init(&s);
    shelf_add(&s, "Middlemarch");
    shelf_add(&s, "Beloved");
    shelf_add(&s, "Ulysses");
    shelf_sort(&s);
    CHECK(strcmp(s.titles[0], "Beloved") == 0);
    CHECK(strcmp(s.titles[1], "Middlemarch") == 0);
    CHECK(strcmp(s.titles[2], "Ulysses") == 0);
    return 0;
}
