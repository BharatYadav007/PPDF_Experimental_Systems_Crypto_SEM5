# Experiment outputs

Benchmark runs create their output directories automatically. The entire `outputs/` folder is excluded from version control; generated files stay on the local machine.

## Research evidence

Preserve the exact raw CSV, summary, manifest and supporting artifacts used for a paper, table or figure. Timings and memory measurements change between runs, so rerunning the program does not recreate the exact historical measurements. Keep publication datasets in a separate research archive with their provenance and relevant source revision.

The supplied exploratory CSV, prior pilot/smoke measurements and refreshed validation snapshots remain available locally under `outputs/`. The reusable synthetic input example is versioned separately at `examples/sample_synthetic_50.jsonl`.

## Generated files

Without `--out`, the benchmark creates a unique `outputs/run_<UTC timestamp>/` directory. It writes `raw_runs.csv`, `summary.csv`, `across_seeds.csv`, `retrievals.jsonl` and `manifest.json`. Encrypted-analysis and custody files depend on the selected options. Generate charts with the separate plotting command.

Use a fresh or empty output directory for every run. Existing results are preserved. The `outputs/` directory is created as needed and is not required to start the benchmark.
