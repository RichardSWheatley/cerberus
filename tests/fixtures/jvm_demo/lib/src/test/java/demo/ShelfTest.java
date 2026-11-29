package demo;

import static org.junit.Assert.*;
import java.util.List;
import org.junit.Test;

public class ShelfTest {
    @Test public void countsBooks() {
        Shelf s = new Shelf();
        s.add("Dune");
        s.add("Emma");
        assertEquals(2, s.count());
    }

    @Test public void sortsTitles() {
        Shelf s = new Shelf();
        s.add("Ulysses");
        s.add("Beloved");
        assertEquals(List.of("Beloved", "Ulysses"), s.sorted());
    }
}
