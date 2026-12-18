from pathlib import Path

from verifier.runner import KernelExecutor, KernelExecuteResult


def get_symbol_offset_from_baseaddr(symbol: str) -> int:
    kernel_executor = KernelExecutor(Path())

    kernel_execute_result: KernelExecuteResult = kernel_executor.run(
        get_syms=True, debug=True
    )

    baseaddr = _extract_offset_from_kallsyms(kernel_execute_result.kallsyms, "_text")
    target_addr = _extract_offset_from_kallsyms(kernel_execute_result.kallsyms, symbol)

    if baseaddr is None:
        raise ValueError("Have not symbol: _text")

    if target_addr is None:
        raise ValueError(f"Have not symbol: {symbol}")

    return target_addr - baseaddr


def get_static_symbol_offset_from_baseaddr(symbol: str) -> int:
    kernel_executor = KernelExecutor(Path())

    kernel_execute_result: KernelExecuteResult = kernel_executor.run(
        get_syms=True, debug=True
    )

    target_addr = _extract_offset_from_kallsyms(kernel_execute_result.kallsyms, symbol)

    if target_addr is None:
        raise ValueError(f"Have not symbol: {symbol}")

    return target_addr


def get_all_symbol_offset_from_baseaddr(
    symbols: list[str], workdir: Path
) -> dict[str, int | None]:
    kernel_executor = KernelExecutor(workdir)

    kernel_execute_result: KernelExecuteResult = kernel_executor.run(
        get_syms=True, debug=True
    )

    baseaddr = _extract_offset_from_kallsyms(kernel_execute_result.kallsyms, "_text")

    result = dict()
    for symbol in symbols:
        target_addr = _extract_offset_from_kallsyms(
            kernel_execute_result.kallsyms, symbol
        )

        if baseaddr is None or target_addr is None:
            result[symbol] = None
        else:
            result[symbol] = target_addr - baseaddr

    return result


def get_all_static_symbol_offset_from_baseaddr(
    symbols: list[str], workdir: Path
) -> dict[str, int | None]:
    kernel_executor = KernelExecutor(workdir)

    kernel_execute_result: KernelExecuteResult = kernel_executor.run(
        get_syms=True, debug=True
    )

    result = dict()
    for symbol in symbols:
        target_addr = _extract_offset_from_kallsyms(
            kernel_execute_result.kallsyms, symbol
        )

        result[symbol] = target_addr

    return result


def _extract_offset_from_kallsyms(kallsyms_str: str, target_symbol: str) -> int | None:
    for line in kallsyms_str.split("\n"):
        try:
            line = line.replace("\t", " ")
            infos = line.split(" ")
            addr_string = infos[0]
            # perm = infos[1]
            symbol = infos[2]

            addr = int(addr_string, 16)
            if symbol == target_symbol:
                return addr
        except (IndexError, ValueError):
            continue

    # raise ValueError(f"Have not symbol: {target_symbol}")
    return None
