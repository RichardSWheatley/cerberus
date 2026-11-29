#include "shelf.h"
#include "check.h"
/* Regression: a NULL or empty title from a bad scan used to be stored. */
int main(void)
{
    shelf_t s;
    shelf_init(&s);
    CHECK(shelf_add(&s, NULL) == -1);
    CHECK(shelf_add(&s, "") == -1);
    CHECK(shelf_count(&s) == 0);
    return 0;
}
