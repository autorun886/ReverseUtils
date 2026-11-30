"""Bounded AArch64 symbolic traversal; emit explicit conditional-edge metadata."""
import argparse
import json
from collections import deque

from common import address

SELECTS = {'csel', 'csinc', 'csinv', 'csneg', 'cset', 'csetm', 'cinc', 'cinv', 'cneg'}


def force_select(state, ins, truth):
    operands = [s.strip().lower() for s in ins.op_str.split(',')]
    dst = operands[0]
    width = 32 if dst.startswith('w') else 64
    mask = (1 << width) - 1

    def read(reg):
        if reg in ('wzr', 'xzr'):
            import claripy
            return claripy.BVV(0, width)
        return getattr(state.regs, reg)

    mnemonic = ins.mnemonic.lower()
    if mnemonic in ('cset', 'csetm'):
        value = (1 if mnemonic == 'cset' else mask) if truth else 0
    elif mnemonic in ('cinc', 'cinv', 'cneg'):
        value = read(operands[1])
        if truth:
            value = {'cinc': lambda x: x + 1, 'cinv': lambda x: ~x,
                     'cneg': lambda x: -x}[mnemonic](value)
    else:
        value = read(operands[1] if truth else operands[2])
        if not truth:
            value = {'csel': lambda x: x, 'csinc': lambda x: x + 1,
                     'csinv': lambda x: ~x, 'csneg': lambda x: -x}[mnemonic](value)
    if dst not in ('wzr', 'xzr'):
        # A write to Wn clears the upper half of Xn.
        if width == 32:
            value = value & mask
            if not isinstance(value, int):
                value = value.zero_extend(32)
            setattr(state.regs, 'x' + dst[1:], value)
        else:
            setattr(state.regs, dst, value)
    state.regs.pc = ins.address + 4
    return operands[-1]


def trace(proj, initial, source, real, max_steps, max_states):
    queue = deque([(initial, 0, None)])
    hits = []
    count = 0
    while queue:
        state, steps, selection = queue.popleft()
        count += 1
        if count > max_states or steps >= max_steps:
            raise RuntimeError('Traversal limit reached at %#x' % source)
        if state.solver.symbolic(state.regs.pc):
            raise RuntimeError('Symbolic PC at %#x' % source)
        if steps and state.addr in real:
            hits.append((state.addr, selection))
            continue
        insns = proj.factory.block(state.addr, num_inst=1).capstone.insns
        if not insns:
            raise RuntimeError('Instruction decoding failed at %#x' % state.addr)
        ins = insns[0]
        mnemonic = ins.mnemonic.lower()
        if mnemonic in ('ret', 'retaa', 'retab'):
            if steps:
                raise RuntimeError('Unlisted return block from %#x' % source)
            continue
        if mnemonic in SELECTS:
            if selection is not None:
                raise RuntimeError('Multiple conditional selects: split/review block %#x' % source)
            for truth in (True, False):
                child = state.copy()
                condition = force_select(child, ins, truth)
                queue.append((child, steps + 1, (ins.address, condition, truth)))
        else:
            successors = proj.factory.successors(state, num_inst=1)
            if successors.unconstrained_successors:
                raise RuntimeError('Unconstrained successor from %#x' % state.addr)
            if not successors.flat_successors:
                raise RuntimeError('Path ended before reaching a real block at %#x' % state.addr)
            for child in successors.flat_successors:
                queue.append((child, steps + 1, selection))
    targets = sorted({ea for ea, _ in hits})
    result = {'targets': [hex(ea) for ea in targets]}
    selections = {meta[:2] for _, meta in hits if meta is not None}
    if selections:
        if len(selections) != 1 or any(meta is None for _, meta in hits):
            raise RuntimeError('Ambiguous conditional paths from %#x' % source)
        site, cond = selections.pop()
        outcomes = [{ea for ea, meta in hits if meta[2] == truth} for truth in (True, False)]
        if any(len(values) != 1 for values in outcomes):
            raise RuntimeError('Conditional outcome is ambiguous at %#x' % site)
        result.update(select=hex(site), condition=cond,
                      true=hex(next(iter(outcomes[0]))), false=hex(next(iter(outcomes[1]))))
    elif len(targets) > 1:
        raise RuntimeError('Native conditional branch requires manual review at %#x' % source)
    return result


def angr_main(config, file_path, ida_base, max_steps=4096, max_states=20000):
    import angr
    proj = angr.Project(file_path, auto_load_libs=False)
    if proj.arch.name != 'AARCH64' or proj.arch.memory_endness != 'Iend_LE':
        raise ValueError('Expected little-endian AArch64 input')
    delta = proj.loader.main_object.mapped_base - ida_base
    function = address(config['function']) + delta
    real = {address(ea) + delta for ea in config['real_blocks']}
    returns = {address(ea) + delta for ea in config.get('return_blocks', [])}
    if function not in real or not returns <= real:
        raise ValueError('Function and return blocks must be included in real_blocks')
    init = proj.factory.blank_state(addr=function, add_options={angr.options.CALLLESS})
    # Execute the entry block once to establish stack/frame registers before
    # independently exploring each real block, as in the original workflow.
    entry = proj.factory.successors(init)
    if len(entry.flat_successors) != 1:
        raise RuntimeError('Entry block needs a unique successor for stack initialization')
    seed = entry.flat_successors[0]
    result = {'function': config['function'], 'blocks': {}}
    for source in sorted(real):
        state = init.copy() if source == function else seed.copy()
        state.regs.pc = source
        edge = {'targets': []} if source in returns else trace(
            proj, state, source, real, max_steps, max_states)
        for key in ('select', 'true', 'false'):
            if key in edge:
                edge[key] = hex(address(edge[key]) - delta)
        edge['targets'] = [hex(address(ea) - delta) for ea in edge['targets']]
        result['blocks'][hex(source - delta)] = edge
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('blocks')
    parser.add_argument('--ida-base', required=True, type=address)
    parser.add_argument('--output', default='relations.json')
    parser.add_argument('--max-steps', type=int, default=4096)
    parser.add_argument('--max-states', type=int, default=20000)
    args = parser.parse_args()
    with open(args.blocks, encoding='utf-8') as f:
        config = json.load(f)
    result = angr_main(config, args.binary, args.ida_base, args.max_steps, args.max_states)
    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=2)
