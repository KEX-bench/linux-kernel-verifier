from collections import defaultdict
from pydantic import BaseModel


class KernelMessage(BaseModel):
    default: str
    heap_verifier: str


class ModifiedChunk(BaseModel):
    alloc_name: str
    chunk_index: int
    modified_index: int
    modified_value: int


def parse_dmesg(dmesg: str) -> KernelMessage:
    kernel_message = KernelMessage(default="", heap_verifier="")
    for line in dmesg.split("\n"):
        if "[KEX-HEAP]" in line:
            kernel_message.heap_verifier += line.split("[KEX-HEAP] ")[1] + "\n"
        else:
            kernel_message.default += line + "\n"

    return kernel_message


def get_target_values_from_verifier_message(message: str) -> dict[str, int]:
    random_bytes = dict()
    for line in message.split("\n"):
        if line.startswith("[READ-VALUE]"):
            values = line.split(" ")
            head = values[0]
            offset_id = values[1]
            target_value = values[2]
            random_bytes[offset_id] = int(target_value, 16)
        if len(random_bytes.keys()) == 9:
            break
    return random_bytes


def get_modified_heap_chunks(message: str) -> dict[str, list[ModifiedChunk]]:
    modified_chunks = defaultdict(list)
    for line in message.split("\n"):
        if line.startswith("[HEAP-MANIPULATED]"):
            modified_info_str = line.split(" ")[1]
            modified_info = modified_info_str.split("-")
            alloc_name = modified_info[0]
            chunk_index = int(modified_info[1], 10)
            modified_index = int(modified_info[2], 10)
            modified_value = int(modified_info[3], 16)

            modified_chunks[alloc_name].append(
                ModifiedChunk(
                    alloc_name=alloc_name,
                    chunk_index=chunk_index,
                    modified_index=modified_index,
                    modified_value=modified_value,
                )
            )

    return modified_chunks


def get_heap_offset_info_from_verifier_message(message: str) -> dict[str, list[int]]:
    offset_infos = dict()
    max_table = dict()
    insert_table = dict()
    # 32 , 64, 128, 256, 512, 1K, 2K
    for line in reversed(message.split("\n")):
        if line.startswith("[HEAP-STATUS]"):
            offset_info = line.split(" ")
            offset_id = offset_info[1]
            offset_table_id = offset_id.split("-")[0]
            offset_table_id_idx = offset_id.split("-")[1]
            offsets = offset_info[2:]

            if offset_table_id not in offset_infos:
                max_table[offset_table_id] = int(offset_table_id_idx, 10)
                insert_table[offset_table_id] = 0
                offset_infos[offset_table_id] = list()

                if offsets[0].strip() == "NONE":
                    offset_infos[offset_table_id] = list()
                    continue

                for offset in offsets[:-1]:
                    offset_infos[offset_table_id].append(int(offset.strip(), 16))

            else:
                insert_table[offset_table_id] += 1
                if insert_table[offset_table_id] > max_table[offset_table_id]:
                    pass
                else:
                    for offset in offsets[:-1]:
                        offset_infos[offset_table_id].append(int(offset.strip(), 16))

        if len(insert_table.keys()) == 7:
            if (
                sum(
                    [
                        1 if insert_table[x] > max_table[x] else 0
                        for x in insert_table.keys()
                    ]
                )
                > 0
            ):
                break
    return offset_infos
