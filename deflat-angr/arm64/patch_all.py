"""IDA patch planning and application. Preview is the default."""
import json

import idaapi
import ida_bytes
import ida_funcs
import idc

from common import NOP, address, branch


def patch_branch(relations, apply=False):
    func_ea = address(relations['function'])
    func = ida_funcs.get_func(func_ea)
    if func is None:
        raise ValueError('Function not found')
    blocks = {b.start_ea: b for b in idaapi.FlowChart(func)}
    plan = []
    for source, edge in relations['blocks'].items():
        source = address(source)
        block = blocks[source]
        targets = [address(ea) for ea in edge['targets']]
        if any(ea not in blocks for ea in targets):
            raise ValueError('Target is not a basic block in this function')
        if not targets:
            continue
        if 'select' in edge:
            site = address(edge['select'])
            true, false = address(edge['true']), address(edge['false'])
            if set(targets) != {true, false}:
                raise ValueError('Conditional targets disagree with metadata')
            if not block.start_ea <= site < block.end_ea or site % 4:
                raise ValueError('Select outside source block')
            if idc.print_insn_mnem(site).lower() not in (
                    'csel', 'csinc', 'csinv', 'csneg', 'cset', 'csetm', 'cinc', 'cinv', 'cneg'):
                raise ValueError('Expected conditional select at %#x' % site)
            condition = edge['condition'].lower()
            if idc.print_operand(site, 3 if idc.print_insn_mnem(site).lower()
                                 in ('csel', 'csinc', 'csinv', 'csneg') else
                                 1 if idc.print_insn_mnem(site).lower()
                                 in ('cset', 'csetm') else 2).lower() != condition:
                raise ValueError('Condition differs from IDA instruction')
            # Only remove an otherwise empty dispatcher tail. Stores, calls,
            # arithmetic and flag updates require a separately reviewed layout.
            for ea in range(site + 4, block.end_ea, 4):
                mnemonic = idc.print_insn_mnem(ea).lower()
                if mnemonic != 'nop' and not (ea == block.end_ea - 4 and mnemonic == 'b'):
                    raise ValueError('Tail has side effects at %#x; review patch layout' % ea)
            data = (branch(site, true) if true == false else
                    branch(site, true, condition) + branch(site + 4, false))
        elif len(targets) == 1:
            site = block.end_ea - 4
            if idc.print_insn_mnem(site).lower() != 'b':
                raise ValueError('Expected terminal B at %#x' % site)
            data = branch(site, targets[0])
        else:
            raise ValueError('Missing conditional-select metadata')
        available = block.end_ea - site
        if len(data) > available or available % 4:
            raise ValueError('Insufficient instruction space at %#x' % site)
        data += NOP * ((available - len(data)) // 4)
        original = ida_bytes.get_bytes(site, len(data))
        if original is None or len(original) != len(data):
            raise ValueError('Unreadable bytes at %#x' % site)
        plan.append((site, original, data))
    # Validate the entire plan before performing the first write.
    for site, original, data in plan:
        print('%#x: %s -> %s' % (site, original.hex(), data.hex()))
    if apply:
        for site, original, data in plan:
            ida_bytes.patch_bytes(site, data)
        ida_funcs.reanalyze_function(func)
    return plan


def patch_file(path, apply=False):
    with open(path, encoding='utf-8') as f:
        return patch_branch(json.load(f), apply=apply)
