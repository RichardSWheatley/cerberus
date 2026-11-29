package demo;

import static org.junit.Assert.*;
import org.junit.Test;

/** Regression: blank titles from a bad scan used to be stored. */
public class BadTitleRegressionTest {
    @Test public void rejectsBlank() {
        Shelf s = new Shelf();
        assertFalse(s.add(" "));
        assertFalse(s.add(null));
        assertEquals(0, s.count());
    }
}
