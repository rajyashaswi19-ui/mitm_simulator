import subprocess

def run_process(command):
    process = subprocess.Popen(command, shell=True)
    return process

def stop_process(process):
    process.terminate()
