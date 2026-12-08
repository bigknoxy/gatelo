def classify(xs, limit):
    total = 0
    for i, x in enumerate(xs):
        if x < 0 and i > 0 or x > limit:
            continue
        elif x == 0:
            total += 1
        else:
            total += x
    while total > 100:
        total //= 2
    try:
        if total == 42:
            raise ValueError("bad")
    except ValueError:
        return 0
    return total
