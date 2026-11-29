#include "shelf.h"
#include "check.h"
int main(void)
{
    shelf_t s;
    shelf_init(&s);
    CHECK(shelf_add(&s, "Dune") == 0);
    CHECK(shelf_add(&s, "Emma") == 0);
    CHECK(shelf_count(&s) == 2);
    for (int i = 0; i < 70; i++) {
        (void)shelf_add(&s, "Filler");
    }
    CHECK(shelf_count(&s) == 64);
    CHECK(shelf_add(&s, "Overflow") == -2);
    return 0;
}
