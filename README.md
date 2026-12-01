# Erbsland Core LDAP

Erbsland Core LDAP is a C++20 LDAPv3 client for reading Active Directory and other LDAP directories on Linux,
macOS and Windows. It runs on the Erbsland Core event loop. A session can read entries by distinguished name
and run several filtered searches concurrently. Connections use verified TLS by default and support anonymous
access and simple bind.

## Add LDAP to your application

Keep the extension at `erbsland/ldap`, alongside `erbsland/core` in your application's repository.
From the project root, add each dependency you need:

```sh
git submodule add https://github.com/erbsland-dev/erbsland-core.git erbsland/core
git submodule add https://github.com/erbsland-dev/erbsland-core-ldap.git erbsland/ldap
git -C erbsland/ldap checkout v1.0.0
```

In `erbsland/CMakeLists.txt`, add Core first so its target is available to LDAP.

```cmake
add_subdirectory(core EXCLUDE_FROM_ALL)
add_subdirectory(ldap EXCLUDE_FROM_ALL)
```

In the application’s top-level `CMakeLists.txt`, add the directory and link the executable to `erbsland::ldap`.

```cmake
cmake_minimum_required(VERSION 3.28)
project(DirectoryRead LANGUAGES CXX)
add_subdirectory(erbsland)
add_executable(directory-read main.cpp)
target_link_libraries(directory-read PRIVATE erbsland::ldap)
```

Use `#include <erbsland/all_ldap.hpp>` to access the client. The
[getting started guide](https://erbsland-dev.github.io/erbsland-core-ldap/usage.html) includes a complete
[C++ example](doc/examples/directory-read.cpp) that connects over TLS and reads the server's naming contexts.

The application chooses its Core revision. While Core is in beta, the extension has no fixed Core version
requirement. We will publish LDAP revisions as needed for compatibility until Core reaches 1.0.0.

## Documentation

- [LDAP documentation](https://erbsland-dev.github.io/erbsland-core-ldap/)
- [LDAP API reference](https://erbsland-dev.github.io/erbsland-core-ldap/reference/index.html)
- [LDAP query tool](https://erbsland-dev.github.io/erbsland-core-ldap/query-tool.html)
- [Using extensions with Erbsland Core](https://core.erbsland.dev/usage/extensions.html)
- [Change log](CHANGELOG.rst)

## Build the development checkout

Run `python3 setup.py` from the repository root with Git, CMake, Ninja and a
[Core-supported compiler](https://core.erbsland.dev/addendum/requirements.html) available.
Setup prefers a sibling `../erbsland-core` checkout, then `test/erbsland-core`, and otherwise clones the latest
tagged Core release. It prepares the tests, the maintenance tool and the Python documentation environment.

```sh
cmake --build cmake-build-debug
ctest --test-dir cmake-build-debug --output-on-failure
```

To build the HTML documentation locally, install Doxygen and run `./erbsland-ldap-tool doc-build`.

## License

Copyright © 2026 Tobias Erbsland. Licensed under the [Apache License, Version 2.0](LICENSE).
