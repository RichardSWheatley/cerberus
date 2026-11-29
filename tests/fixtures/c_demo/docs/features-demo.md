# Features: shelf demo

| Feature id | Groups | What it proves | Tests |
|---|---|---|---|
| `add-books` | core, shelf | Books are added and the shelf stops at 64 | shelf.count |
| `sort-shelf` | core, shelf | Titles sort alphabetically | shelf.sort |
| `reject-bad-title` | shelf, regression | A NULL or empty title from a bad scan is rejected | shelf.null_title |
| `big-shelf-speed` | perf | Sorting full shelves stays fast | perf:shelf.big_shelf |
| `export-csv` | export | Shelf exports to CSV | |
