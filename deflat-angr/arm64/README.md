# ARM64 / AArch64 移植

对应原项目的真实块识别、angr 后继恢复、IDA 补丁三个步骤。支持小端 AArch64；不含硬编码样本地址。原目录文件保持原样。

## 1. IDA 导出候选块

将本目录加入 IDA Python 搜索路径，在已分析完成的函数上运行：

```python
import sys
sys.path.insert(0, r'D:\reverse\utils\deflat-angr\arm64')
from find_all_block import find_all_real_blocks
find_all_real_blocks(0xFUNCTION, output_path=r'D:\work\blocks.json')
```

将 `0xFUNCTION` 替换为函数地址。自动识别针对具有共享回边汇聚块的典型平坦化布局；复杂布局使用 `dispatcher_ea=` 和 `converge_ea=` 显式指定。检查 JSON 的 `real_blocks` / `return_blocks`，补全所有真实块与出口，移除误识别的分发块。多层分发器需要人工整理候选集合。

## 2. angr 恢复关系

在安装了 angr 的独立 Python 环境运行（IDA 内无需安装 angr）：

```text
python -m pip install -r requirements.txt
python find_block_relation.py INPUT_BINARY blocks.json --ida-base 0x0 --output relations.json
```

`--ida-base` 是 IDA 中该模块的映像基址，不是函数地址；例如 IDA ELF 基址为 `0x400000` 时传 `0x400000`。工具用 CLE 映像基址换算，输出地址仍为 IDA 地址。可通过 `--max-steps` / `--max-states` 调整遍历上限。

处理 `CSEL/CSINC/CSINV/CSNEG` 及 `CSET/CSETM/CINC/CINV/CNEG` 别名，分别强制执行指令条件成立与不成立时的寄存器语义，保留 condition/true/false 元数据。W 寄存器写入会清零 X 寄存器高 32 位。每条路径支持一次条件选择；原生多后继条件跳转、多个选择、符号 PC、超限或不完整路径会报错，供人工拆块与复核。

与原工具一样，每个真实块从执行序言后的状态独立开始，跳过调用；结果是用于审阅的候选关系。依赖跨块内存、调用返回值、循环上下文或复杂状态计算的函数需要定制初始化及符号执行策略。强制选择会探索原条件约束下未必可达的边，应用前应核对反汇编及实际执行。

## 3. IDA 预览并应用

```python
from patch_all import patch_file
plan = patch_file(r'D:\work\relations.json')  # 只预览
plan = patch_file(r'D:\work\relations.json', apply=True)
```

直接编码 `B`、`B.cond` 和 4 字节 NOP，检查对齐、跳转范围和块内空间。条件补丁使用元数据中的原条件，不依赖后继列表顺序。整份计划检查通过后才写入 IDB；原始字节保存在返回的计划中，IDA 也保留 patched bytes 记录。

条件补丁要求选择指令之后只有 NOP 和末尾 B，且双分支至少有 8 字节空间。含状态写栈、其他寄存器计算或业务操作的尾部需要人工设计补丁位置，工具会提示具体地址。需确认选择指令目标寄存器在新后继中不再被读取。单后继仅替换末尾 B。不自动删除其余块，以保留共享出口、异常路径和人工分析证据。通过 IDA 的 patched bytes 功能另存文件后，再做运行验证。
