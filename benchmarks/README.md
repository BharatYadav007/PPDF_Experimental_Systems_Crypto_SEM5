# Standalone manuscript benchmark

`ppdf_benchmark.py` is the supplied, unmodified exploratory script. Its supplied results are in `../outputs/ppdf_results.csv`; the manuscript is in `../research/`. It requires Python with `cryptography` installed, already covered by the root `requirements.txt`.

Run from the repository root using ordinary Python (without `-O`, because decryption validation uses `assert`). The script writes CSV to standard output and environment information to standard error. It takes no command-line options; sizes are 1,000/5,000/10,000, with one warm-up per mode/size and 20 measured repetitions, numbered 0-19. Modes run in deterministic shuffled order within each repetition. Corpus seeds are `20260910 + n`.

To save a new run in PowerShell or another shell, the following command uses exclusive file creation so an existing result cannot be overwritten. Choose another filename for subsequent runs:

```bash
python -c "import subprocess,sys; f=open('outputs/exploratory_rerun.csv','xb'); e=open('outputs/exploratory_rerun_environment.txt','xb'); subprocess.run([sys.executable,'benchmarks/ppdf_benchmark.py'],stdout=f,stderr=e,check=True)"
```

Keep the supplied `outputs/ppdf_results.csv` unchanged. Record the machine, CPU, OS, interpreter, exact dependency versions and source revision for any new measurements. This script's stderr reports OS/Python/cryptography, but not all of that provenance. If execution fails, treat the newly created partial output as incomplete.

This CSV is not input to `ppdf_eval.plot_results`, which expects the package's `summary.csv` schema. Keep the supplied column names and use the script's field definitions when analyzing these results.
