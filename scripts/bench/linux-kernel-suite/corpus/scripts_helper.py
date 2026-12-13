import subprocess

def tp_py_shell_exec(target_arg: str) -> None:
    subprocess.run(f"dtc -I dts -O dtb {target_arg}", shell=True, check=True)

