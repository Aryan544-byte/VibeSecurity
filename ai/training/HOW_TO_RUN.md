# How to train the model (version 2)

You run everything yourself. You need no machine learning knowledge: follow the steps and send
back what is asked for.

## Before you start

| Check | Why |
|---|---|
| About 30 GB free on D: | Download and unpacking |
| Internet data for 12.7 GB | The dataset is downloaded again |
| Laptop plugged in, vents clear | The graphics card gets hot |
| Games and heavy programs closed | They use graphics memory |

Open **Windows PowerShell**. Use one window and leave it open.

## Step 1: get and clean the data (no training yet)

```powershell
D:\Scanner\VibeSecurity\ai\training\prepare_v2.bat
```

What you will see, in this order:

| Message | Meaning |
|---|---|
| `Downloading CVEfixes ...` then, every 10 seconds, `3.20 of 12.71 GB (25%) \| 17.80 MB/s \| about 9 min left` | Downloading, with speed and estimated time left |
| `Checking the download` | Making sure the file is not damaged |
| `Reading ... (this takes a long time)` | Unpacking. A line appears every 100,000 rows |
| `Cleaning the data` | Removing untrustworthy examples |
| `Cleaning level {...}` | Which rule level was needed |
| `Data is ready.` | Done |

**Stopping:** press `Ctrl+C`. Running the same command again continues the download. If you stop
during unpacking, unpacking starts again, but the download is kept.

## Step 2: send the data check

Open this folder:

```powershell
explorer D:\Scanner\VibeSecurity\ai\training\data\v2
```

Send me these two files (or paste their contents):

- `audit.json`: how many examples were kept, and why others were thrown away
- `audit_examples.txt`: 15 real examples, each "before the fix" and "after the fix"

I check whether the changes look like real security fixes. **Train only after that check**,
because training on bad examples wastes hours.

## Step 3: train and test

```powershell
D:\Scanner\VibeSecurity\ai\training\train_v2.bat
```

- A `loss` line appears every 20 updates. Slowly falling is normal.
- A `Validation` line appears after each of the 4 rounds.
- The test runs by itself at the end.

**Stopping:** press `Ctrl+C` **once** and wait for `Saved`. If Windows asks to terminate the batch
job, answer `Y`. Run the same command again to continue.

## Step 4: read the result

The last lines say one of these:

- `PASSED: worth connecting to the scanner.`
- `NOT PASSED: do not connect this model to the scanner.` followed by the checks it failed

Either way, send me this file:

```powershell
notepad D:\Scanner\VibeSecurity\ai\training\runs\codebert-v2\test_report.json
```

Nothing is connected to your scanner unless it passes and you agree.

## Step 5 (only if it did not pass): try four setups

```powershell
D:\Scanner\VibeSecurity\ai\training\experiments.bat
```

It trains four variants one after another (expect an hour or more), chooses the best using
validation data only, then tests that one against the same pass mark. `Ctrl+C` once stops it
safely; running it again continues. At the end, send me `runs\experiments.json` and the test
report it prints. Keep `data\cvefixes_v2.db`: this step needs it.

## If something goes wrong

| Message | What to do |
|---|---|
| `Server problem: ... Trying again` | Nothing: the dataset server is busy and the script waits and retries. You can press `Ctrl+C` and try later |
| `HTTP Error 503` and the script stops | You have an older copy of the script; run the command again |
| `Need about 30 GB free` | Free space on D: and run again |
| `Less than 3 GB free on this drive` | Same |
| `Checksum mismatch` | Delete `CVEfixes_v1.0.8.part` in `ai\training\data`, run again |
| `The dump did not have the expected tables` | Send me the message. The download is kept |
| `The data did not pass its checks` | Send me `audit.json`. Do not delete anything |
| `PyTorch cannot see the GPU` | Update the NVIDIA driver, restart, run again |
| `GPU out of memory` | Close other programs. If it repeats, run the command below |
| Anything else | Send me the last 20 lines of `ai\training\runs\log.txt` |

Smaller settings for the out-of-memory case (starts a separate run):

```powershell
D:\Scanner\VibeSecurity\ai\training\train_v2.bat --name codebert-v2-small --batch 2 --accumulate 8
```

## What is saved, and what you may delete

| Item | Keep? |
|---|---|
| `ai\training\runs\` | Keep: your models and reports. Back it up yourself; git ignores it |
| `ai\training\data\v2\` | Keep: the cleaned data |
| `ai\training\data\CVEfixes_v1.0.8.zip` | Delete only after training is finished and you are satisfied |
| `ai\training\data\cvefixes_v2.db` | Same. With it, cleaning rules can change without unpacking again |
