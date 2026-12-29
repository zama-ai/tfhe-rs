# GPU operations

This document is the support matrix for all TFHE-rs integer operations, giving the GPU support status for each.

{% hint style="info" %}
All GPU operations follow the same syntax as the CPU operations. See each linked CPU page for details.
{% endhint %}

## Arithmetic operations

See [Arithmetic operations](../../fhe-computation/operations/arithmetic-operations.md) on the CPU side.

| name                                                                                                                              | symbol          | `Enc`/`Enc`          | `Enc`/ `Int`               |
|-----------------------------------------------------------------------------------------------------------------------------------|-----------------|----------------------|----------------------------|
| [Neg](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.neg-1)                                                           | `-`             | :heavy\_check\_mark: | N/A                        |
| [Add](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.add-1)                                                           | `+`             | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Sub](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.sub-1)                                                           | `-`             | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Mul](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.mul-1)                                                           | `*`             | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Div](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.div-1)                                                           | `/`             | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Rem](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.rem-1)                                                           | `%`             | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Div/Rem](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.div_rem)                                                     | `div_rem`       | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Integer logarithm](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.ilog2)                                             | `ilog2`         | :heavy\_check\_mark: | N/A                        |
| [Count trailing/leading ones](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.leading_ones)                            | `leading_ones`  | :heavy\_check\_mark: | N/A                        |
| [Count trailing/leading zeros](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.leading_zeros)                          | `leading_zeros` | :heavy\_check\_mark: | N/A                        |
| [Count ones](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.count_ones)                                               | `count_ones`    | :heavy\_check\_mark: | N/A                        |
| [Count zeros](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.count_zeros)                                             | `count_zeros`   | :heavy\_check\_mark: | N/A                        |

## Bitwise operations

See [Bitwise operations](../../fhe-computation/operations/bitwise-operations.md) on the CPU side.

| name                                                                                                                              | symbol          | `Enc`/`Enc`          | `Enc`/ `Int`               |
|-----------------------------------------------------------------------------------------------------------------------------------|-----------------|----------------------|----------------------------|
| [Not](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.not-1)                                                           | `!`             | :heavy\_check\_mark: | N/A                        |
| [BitAnd](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.bitand-1)                                                     | `&`             | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [BitOr](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.bitor-1)                                                       | `\|`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [BitXor](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.bitxor-1)                                                     | `^`             | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Shr](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.shr-1)                                                           | `>>`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Shl](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.shl-1)                                                           | `<<`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Rotate right](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.rotate_right-3)                                         | `rotate_right`  | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Rotate left](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.rotate_left-3)                                           | `rotate_left`   | :heavy\_check\_mark: | :heavy\_check\_mark:       |

## Comparison operations

See [Comparison operations](../../fhe-computation/operations/comparison-operations.md) on the CPU side.

| name                                                                                                                              | symbol          | `Enc`/`Enc`          | `Enc`/ `Int`               |
|-----------------------------------------------------------------------------------------------------------------------------------|-----------------|----------------------|----------------------------|
| [Greater than](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.gt-2)                                                   | `gt`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Greater or equal than](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.ge-2)                                          | `ge`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Lower than](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.lt-2)                                                     | `lt`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Lower or equal than](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.le-2)                                            | `le`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Equal](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.eq-2)                                                          | `eq`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Not Equal](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.ne-2)                                                      | `ne`            | :heavy\_check\_mark: | :heavy\_check\_mark:       |

## Min/Max operations

See [Min/Max operations](../../fhe-computation/operations/min-max-operations.md) on the CPU side.

| name                                                                                                                              | symbol          | `Enc`/`Enc`          | `Enc`/ `Int`               |
|-----------------------------------------------------------------------------------------------------------------------------------|-----------------|----------------------|----------------------------|
| [Min](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.min-1)                                                           | `min`           | :heavy\_check\_mark: | :heavy\_check\_mark:       |
| [Max](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.max-1)                                                           | `max`           | :heavy\_check\_mark: | :heavy\_check\_mark:       |

## Ternary conditional operations

See [Ternary conditional operations](../../fhe-computation/operations/ternary-conditional-operations.md) on the CPU side.

| name                                                                                                                              | symbol          | `Enc`/`Enc`          | `Enc`/ `Int`               |
|-----------------------------------------------------------------------------------------------------------------------------------|-----------------|----------------------|----------------------------|
| [Ternary operator](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.select)                                             | `select`        | :heavy\_check\_mark: | :heavy\_multiplication\_x: |

## Casting operations

See [Casting operations](../../fhe-computation/operations/casting-operations.md) on the CPU side.

| name                                                                                                                              | symbol          | `Enc`/`Enc`          | `Enc`/ `Int`               |
|-----------------------------------------------------------------------------------------------------------------------------------|-----------------|----------------------|----------------------------|
| [Cast (into dest type)](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.cast_into)                                     | `cast_into`     | :heavy\_check\_mark: | N/A                        |
| [Cast (from src type)](https://docs.rs/tfhe/latest/tfhe/struct.FheInt.html#method.cast_from-2)                                    | `cast_from`     | :heavy\_check\_mark: | N/A                        |

## Boolean operations

See [Boolean operations](../../fhe-computation/operations/boolean-operations.md) on the CPU side.

| name                                                                             | symbol | `Enc`/`Enc`          | `Enc`/ `Int`         |
|----------------------------------------------------------------------------------|--------|----------------------|----------------------|
| [BitAnd](https://docs.rs/tfhe/latest/tfhe/struct.FheBool.html#method.bitand)     | `&`    | :heavy\_check\_mark: | :heavy\_check\_mark: |
| [BitOr](https://docs.rs/tfhe/latest/tfhe/struct.FheBool.html#method.bitor)       | `\|`   | :heavy\_check\_mark: | :heavy\_check\_mark: |
| [BitXor](https://docs.rs/tfhe/latest/tfhe/struct.FheBool.html#method.bitxor)     | `^`    | :heavy\_check\_mark: | :heavy\_check\_mark: |
| [Not](https://docs.rs/tfhe/latest/tfhe/struct.FheBool.html#method.not)           | `!`    | :heavy\_check\_mark: | N/A                  |

## String operations

See [String operations](../../fhe-computation/operations/string-operations.md) on the CPU side.

Encrypted strings and operations on encrypted strings are not supported on GPU.

## Dot product

See [Dot product](../../fhe-computation/operations/dot-product.md) on the CPU side.

The dot product is not supported on GPU.
