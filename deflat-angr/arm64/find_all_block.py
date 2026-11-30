"""Run in IDA: export candidate real blocks; inspect candidates before analysis."""
import json
import idaapi
import idc


def find_all_real_blocks(func_ea, dispatcher_ea=None, converge_ea=None,
                         output_path=None):
    func = idaapi.get_func(func_ea)
    if func is None:
        raise ValueError('Address is outside a function')
    blocks = list(idaapi.FlowChart(func))
    by_start = {b.start_ea: b for b in blocks}
    # The convergence block is usually a branch-only block with many predecessors.
    if converge_ea is None:
        candidates = [b for b in blocks if b.end_ea - b.start_ea == 4
                      and idc.print_insn_mnem(b.start_ea).lower() == 'b'
                      and len(list(b.preds())) > 1]
        if not candidates:
            raise ValueError('Specify converge_ea for this dispatcher layout')
        converge = max(candidates, key=lambda b: len(list(b.preds())))
    else:
        converge = by_start[converge_ea]
    successors = list(converge.succs())
    if dispatcher_ea is None:
        if len(successors) != 1:
            raise ValueError('Specify dispatcher_ea explicitly')
        dispatcher_ea = successors[0].start_ea
    dispatcher = by_start[dispatcher_ea]
    real = {func.start_ea}
    real.update(b.start_ea for b in converge.preds()
                if b.start_ea not in (dispatcher_ea, converge.start_ea))
    real.update(b.start_ea for b in dispatcher.preds()
                if b.start_ea != converge.start_ea)
    returns = []
    for b in blocks:
        last = idc.prev_head(b.end_ea, b.start_ea)
        if idc.print_insn_mnem(last).lower() in ('ret', 'retaa', 'retab'):
            returns.append(b.start_ea)
    real.update(returns)
    result = {'function': hex(func.start_ea),
              'real_blocks': [hex(ea) for ea in sorted(real)],
              'return_blocks': [hex(ea) for ea in sorted(returns)],
              'dispatcher': hex(dispatcher_ea), 'converge': hex(converge.start_ea)}
    if output_path:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))
    return result
