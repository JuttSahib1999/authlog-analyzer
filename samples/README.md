# Sample Log Files for Testing

This directory contains sample log files for testing the AuthLog Analyzer.

## Files

- `sample_windows_security.txt` - Simulated Windows Event Log (EventID 4625)
- `sample_linux_auth.log` - Simulated Linux auth.log entries

## Quick Test

```bash
# Test with Windows logs
python ../authlog_analyzer.py -f sample_windows_security.txt -j -c

# Test with Linux logs  
python ../authlog_analyzer.py -f sample_linux_auth.log -j -c

# Test with both
python ../authlog_analyzer.py -f sample_windows_security.txt sample_linux_auth.log -j -c

Expected Output
The tool will identify:

10 failed Windows login attempts from 4 unique IPs

8 failed Linux SSH attempts from 3 unique IPs

All mapped to MITRE ATT&CK T1110 (Brute Force)