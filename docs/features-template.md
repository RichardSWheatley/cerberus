# Features: <app>

Every feature the app promises, and the tests that prove it. `python -m cerberus
verify` reads this table. Format and test-name rules: docs/verify.md.

| Feature id | Groups | What it proves | Tests |
|---|---|---|---|
| `example-feature` | core | One sentence a person would check | unit:TestTarget/ExampleTests |
| `example-past-bug` | regression | The crash from <commit> stays fixed | integration:TestTarget/ExampleRegressionTests |
