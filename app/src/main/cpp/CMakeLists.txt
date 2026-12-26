cmake_minimum_required(VERSION 3.18.1)

project(pocketsec_pty LANGUAGES C)

add_library(pocketsec_pty SHARED
    pocketsec_pty.c
    pocketsec_pty_core.c
)

target_compile_options(pocketsec_pty PRIVATE
    -Wall
    -Wextra
    -Werror
    -O2
    -fvisibility=hidden
)

target_link_options(pocketsec_pty PRIVATE
    -Wl,-z,max-page-size=16384
)
