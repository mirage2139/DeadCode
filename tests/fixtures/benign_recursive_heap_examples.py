"""Small first-party runtime oracles. Only explicitly named finite probes are called."""


def paint_list(values, rounds):
    if rounds == 0:
        return values
    values[0] = True
    values[2] = None
    return paint_list(values, rounds - 1)


def list_entry():
    original = [False, 'preserve', False]  # list-allocation
    return paint_list(original, 3)


def list_postcondition():
    original = [False, 'preserve', False]
    result = paint_list(original, 3)
    if result is original:
        if len(result) == 3:
            if result[0] is True:
                if result[1] == 'preserve':
                    if result[2] is None:
                        return 'same allocation and all slots match'
    return ()


def paint_dict(packet, rounds):
    if rounds == 0:
        return packet
    packet['done'] = True
    packet['pending'] = None
    return paint_dict(packet, rounds - 1)


def dict_entry():
    original = {'done': False, 'pending': True, 'label': 'preserve'}  # dict-allocation
    return paint_dict(original, 3)


def dict_postcondition():
    original = {'done': False, 'pending': True, 'label': 'preserve'}
    result = paint_dict(original, 3)
    if result is original:
        if len(result) == 3:
            if result['done'] is True:
                if result['pending'] is None:
                    if result['label'] == 'preserve':
                        return 'same allocation and all keys match'
    return ()


def decide_replacement(values, rounds):
    if rounds == 0:
        return ['fresh']  # replacement-allocation
    values[0] = 'finished'
    return decide_replacement(values, rounds - 1)


def replacement_entry():
    original = [False]
    return decide_replacement(original, 2)


def replacement_postcondition():
    original = [False]
    result = decide_replacement(original, 2)
    if result is original:
        return ()
    if len(result) == 1:
        if result[0] == 'fresh':
            if original[0] == 'finished':
                return 'distinct allocation and both slots match'
    return ()


def after_external_pick(values, steps, update):
    if steps == 0:
        return values
    update(values)
    return after_external_pick(values, steps - 1, update)


def unknown_slot(update):
    return after_external_pick([False], 1, update)[0]


def stop_or_loop(packet, stop):
    if stop is None:
        return packet
    return stop_or_loop(packet, stop)


def stop_example():
    original = {'done': True}
    return stop_or_loop(original, None)


def no_finite_exit():
    return stop_or_loop({'done': True}, True)


def list_left(values, left_stop, right_stop):
    values[0] = 'left'
    if left_stop is None:
        return values
    return list_right(values, left_stop, right_stop)


def list_right(values, left_stop, right_stop):
    values[0] = 2
    if right_stop is None:
        return values
    return list_left(values, left_stop, right_stop)


def alternating_list_entry(left_stop, right_stop):
    original = [False, 'preserve']  # alternating-list-allocation
    return list_left(original, left_stop, right_stop)


def alternating_list_postcondition(left_stop, right_stop):
    original = [False, 'preserve']
    result = list_left(original, left_stop, right_stop)
    if result is original:
        if len(result) == 2:
            if result[1] == 'preserve':
                return result[0]
    return ()


def dict_left(first, second, left_stop, right_stop):
    first['value'] = 'left'
    if left_stop is None:
        return second
    return dict_right(first, second, left_stop, right_stop)


def dict_right(first, second, left_stop, right_stop):
    second['value'] = 2
    if right_stop is None:
        return first
    return dict_left(first, second, left_stop, right_stop)


def alternating_dict_entry(left_stop, right_stop):
    original = {'value': False, 'label': 'preserve'}  # alternating-dict-allocation
    return dict_left(original, original, left_stop, right_stop)


def alternating_dict_postcondition(left_stop, right_stop):
    original = {'value': False, 'label': 'preserve'}
    result = dict_left(original, original, left_stop, right_stop)
    if result is original:
        if len(result) == 2:
            if result['label'] == 'preserve':
                return result['value']
    return ()


def choose(flag, left, right):
    if flag is None:
        return left
    return right


def possibly_aliased_slot(flag, left_stop, right_stop):
    left = [False, 'first']
    right = [False, 'second']
    selected = choose(flag, left, right)
    return list_left(selected, left_stop, right_stop)
