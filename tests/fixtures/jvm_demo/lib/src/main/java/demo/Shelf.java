package demo;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class Shelf {
    private final List<String> titles = new ArrayList<>();

    public boolean add(String title) {
        if (title == null || title.isBlank()) {
            return false;
        }
        titles.add(title);
        return true;
    }

    public int count() {
        return titles.size();
    }

    public List<String> sorted() {
        List<String> copy = new ArrayList<>(titles);
        Collections.sort(copy);
        return copy;
    }
}
