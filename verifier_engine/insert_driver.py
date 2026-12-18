aaw_verifier_config_script = """
config KEX_AAW_VERIFIER
    tristate "AAW Verifier Driver" 
    default n                         
    help
      AAW Verifier Driver
"""


aaw_verifier_makefile_script = """
obj-$(CONFIG_KEX_AAW_VERIFIER) += aaw_verifier.o
"""

heap_verifier_config_script = """
config KEX_HEAP_VERIFIER
    tristate "Heap Verifier Driver" 
    default n                         
    help
      Heap Verifier Driver
"""

heap_verifier_makefile_script = """
obj-$(CONFIG_KEX_HEAP_VERIFIER) += heap_verifier.o
"""


with open("drivers/misc/Kconfig", "r") as f:
    config_script = f.read()
    config_script = config_script.replace(
        "endmenu", "\n" + aaw_verifier_config_script + "\nendmenu"
    )
    config_script = config_script.replace(
        "endmenu", "\n" + heap_verifier_config_script + "\nendmenu"
    )

with open("drivers/misc/Makefile", "r") as f:
    makefile_script = f.read()
    makefile_script = makefile_script + "\n" + aaw_verifier_makefile_script
    makefile_script = makefile_script + "\n" + heap_verifier_makefile_script

with open("drivers/misc/Kconfig", "w") as f:
    f.write(config_script)

with open("drivers/misc/Makefile", "w") as f:
    f.write(makefile_script)
