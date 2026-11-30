# %%
import numpy as np

# Create two 2x2 matrices using hexadecimal notation
matrix_A = np.array([[0x32, 0x88, 0x31, 0xe0],
                     [0x43, 0x5a, 0x31, 0x37],
                     [0xf6, 0x30, 0x98, 0x07],
                     [0xa8, 0x8d, 0xa2, 0x34]])

matrix_B = np.array([[0x2b, 0x28, 0xab, 0x09],
                     [0x7e, 0xae, 0xf7, 0xcf],
                     [0x15, 0xd2, 0x15, 0x4f],
                     [0x16, 0xa6, 0x88, 0x3c]])

# Perform element-wise XOR
result = matrix_A ^ matrix_B

print("Result Matrix (in standard integers):")
print(result)

# To view the result matrix back in Hexadecimal format:
hex_vfunc = np.vectorize(lambda x: f"0x{x:02X}")
hex_result = hex_vfunc(result)

print("\nResult Matrix (Formatted as Hex):")
print(hex_result)

