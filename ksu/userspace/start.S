    .text
    .global _start
    .type _start, %function
_start:
    mov x0, sp
    bl c_main
    mov x8, #93
    mov x0, #1
    svc #0
