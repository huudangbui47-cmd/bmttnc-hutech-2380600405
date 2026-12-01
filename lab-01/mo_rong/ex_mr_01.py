import itertools

lst = [1, 2, 3]
hoan_vi = list(itertools.permutations(lst))

print("Các hoán vị của danh sách [1, 2, 3] là:")
for hv in hoan_vi:
    print(hv)
