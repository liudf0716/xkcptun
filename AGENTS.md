cmake -B build -DAUTO_INSTALL_DEPS=OFF && cmake --build build -j4
ctest --test-dir build --output-on-failure
