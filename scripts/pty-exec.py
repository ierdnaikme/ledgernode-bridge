"""Runs a command in a pseudo-terminal and answers its prompts, as a person would type.

PTY_SCRIPT holds lines "EXPECT<TAB>SEND": when the output matches EXPECT (a regular expression), SEND
is typed, with \\r for Enter. SEND "__ECHO_PASSPHRASE__" types back the passphrase `lnbridge setup`
showed. The command's output is copied to standard output. Exits with the command's status.
"""
import os
import pty
import re
import select
import sys
import time

cmd = sys.argv[1:]
steps = []
for line in os.environ.get("PTY_SCRIPT", "").splitlines():
    if line:
        exp, snd = line.split("\t", 1)
        steps.append((re.compile(exp), snd.replace("\\r", "\r").replace("\\n", "\n")))

pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)

buf = b""
step = 0
deadline = time.time() + float(os.environ.get("PTY_TIMEOUT", "60"))
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.2)
    if ready:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        while step < len(steps) and steps[step][0].search(buf.decode("utf-8", "replace")):
            snd = steps[step][1]
            if snd == "__ECHO_PASSPHRASE__":
                m = re.search(r"\n    ([0-9a-z]{4}(?:-[0-9a-z]{4}){5})\r?\n", buf.decode("utf-8", "replace"))
                if not m:
                    sys.exit("pty-exec: no passphrase in the output")
                snd = m.group(1) + "\r"
            os.write(fd, snd.encode("utf-8"))
            step += 1
    else:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == pid:
            sys.exit(os.waitstatus_to_exitcode(status))
else:
    sys.exit("pty-exec: timed out")

_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
