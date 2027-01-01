# Check TrapAI on a Windows 10 or 11 PC

This check passes on GitHub's Windows Server and Windows 11 machines. It has not been run on an ordinary PC yet, with other antivirus software, OneDrive or sleep. That is what you can find out with it. It takes about two minutes, installs nothing, and needs no administrator rights.

## Steps

1. Install Python 3.11 or newer from [python.org](https://www.python.org/downloads/windows/), if you do not have it. Tick **Add python.exe to PATH**.
2. Download TrapAI from GitHub with **Code > Download ZIP**, on the branch you want to check. Right-click the file and choose **Extract All**.
3. Open the extracted folder that contains `README.md`. Click the address bar, type `powershell` and press Enter.
4. Run:

   ```powershell
   python scripts\windows_check.py
   ```

5. Near the end, a test notification appears. Answer whether you saw it.
6. Look at the last lines. `RESULT: everything worked` is what we hope for. The details are in `trapai-windows-report.txt` in the same folder.

## Optional

Does TrapAI survive the PC going to sleep? This asks you to put it to sleep for a minute:

```powershell
python scripts\windows_check.py --sleep
```

Does it work in Documents, where OneDrive may be active?

```powershell
python scripts\windows_check.py --folder ([Environment]::GetFolderPath('MyDocuments'))
```

If OneDrive is on, it may upload the invented file before the check deletes it.

## What it does

- It makes one temporary folder with an invented file, and deletes it at the end.
- It opens that file with Command Prompt, Python and PowerShell, and checks that TrapAI names each one.
- It freezes a TrapAI that it started itself, to see whether the watchdog closes it.
- It runs the demo of both products.
- It shows one test notification.

It sends nothing. The report lists the Windows and Python versions, your antivirus products, and the names of programs that opened the invented file. It has no user name, computer name or folder paths.

If your antivirus warns about the check, please note the exact message. That is a useful result too.
