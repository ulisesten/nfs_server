add_executable(cws_demo demo.c)
target_link_libraries(cws_demo PRIVATE cws)
set_target_properties(cws_demo PROPERTIES
    OUTPUT_NAME cws_demo
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(cws_ws_demo ws_demo.c)
target_link_libraries(cws_ws_demo PRIVATE cws)
set_target_properties(cws_ws_demo PROPERTIES
    OUTPUT_NAME cws_ws_demo
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
