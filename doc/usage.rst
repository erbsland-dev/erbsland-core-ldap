****************************
Use LDAP in Your Application
****************************

Add the extension
=================

From the root of your application repository, add Core at ``erbsland/core`` if you do not already use it.
Place LDAP beside it at ``erbsland/ldap``.

.. code-block:: shell

    git submodule add https://github.com/erbsland-dev/erbsland-core.git erbsland/core
    git submodule add https://github.com/erbsland-dev/erbsland-core-ldap.git erbsland/ldap
    git -C erbsland/ldap checkout v1.0.0
    git add .gitmodules erbsland/core erbsland/ldap

Commit the submodule revisions with your application. After cloning it, run
``git submodule update --init --recursive`` to restore that combination.
Your application selects its Core revision. While Core is in beta, LDAP leaves the Core version open and
will receive compatibility revisions as needed. See
`Use an Extension <https://core.erbsland.dev/usage/extensions.html>`_ for Core's integration guide.

In ``erbsland/CMakeLists.txt``, add the dependencies in build order.

.. code-block:: cmake

    add_subdirectory(core EXCLUDE_FROM_ALL)
    add_subdirectory(ldap EXCLUDE_FROM_ALL)

In the application's top-level ``CMakeLists.txt``, link the LDAP target. It supplies the extension's public
headers and links the same Core library as the application.

.. code-block:: cmake

    cmake_minimum_required(VERSION 3.28)
    project(DirectoryRead LANGUAGES CXX)

    add_subdirectory(erbsland)
    add_executable(directory-read main.cpp)
    target_link_libraries(directory-read PRIVATE erbsland::ldap)

Read the directory's naming contexts
====================================

Save the following as ``main.cpp`` and replace ``directory.example.org`` with your directory's host name.
The example connects anonymously over verified TLS on port 636. It reads the root DSE, the server entry whose
attributes describe the directory. Each ``namingContexts`` value is a base DN that the server manages.

.. literalinclude:: examples/directory-read.cpp
    :language: cpp
    :start-at: #include

Configure with ``cmake -S . -B build`` and build with ``cmake --build build --config Release``.
Run the resulting ``directory-read`` executable. If the server requires a bind, call
``ConnectionOptions::setSimpleBind()`` with the directory identity and password before creating the session.
The default TLS profile uses the system trust store. See :doc:`query-tool` for an example of supplying a custom CA.

The session calls ``onReady`` after the connection and any configured bind succeed. Prepare the request there,
attach the result and error handlers, then call ``send()``. The request's ``onFinal`` closes the session after
either outcome, and the session's ``onFinal`` exits the application loop.

To search several entries, pass a ``SearchOptions`` value to ``Session::searchObjects()`` and use the same
request callbacks. Build equality filters from input with ``Filter::equal()`` so the value is escaped correctly.
The request error callback receives any entries collected before the failure. See :doc:`reference/reads` for
search scopes, attribute selection and result access.
