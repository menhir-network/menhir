// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SUPPORT_CLEANSE_H
#define BITCOIN_SUPPORT_CLEANSE_H

#include <cstdlib>

/** Secure overwrite a buffer (possibly containing secret data) with zero-bytes. The write
 * operation will not be optimized out by the compiler. */
void memory_cleanse(void *ptr, size_t len);

/** Number of CleanseOnExit guards finished on this thread (MNH-52). The tests read it around a call, to show that the
 * call ran the guard it is meant to run; production code does not read it. */
inline thread_local size_t g_cleanse_on_exit_runs{0};

/**
 * Wipes the bytes of a container with memory_cleanse when the guard goes out of scope, on every exit path, exceptions
 * included (MNH-52). For the plain temporaries that a secure type cannot replace, such as the output of ParseHex.
 * The guard does not own the container: declare it after the container, so that it is destroyed first.
 */
template <typename Container>
class CleanseOnExit
{
    Container& m_container;

public:
    explicit CleanseOnExit(Container& container) noexcept : m_container{container} {}
    CleanseOnExit(const CleanseOnExit&) = delete;
    CleanseOnExit& operator=(const CleanseOnExit&) = delete;
    ~CleanseOnExit()
    {
        memory_cleanse(m_container.data(), m_container.size() * sizeof(typename Container::value_type));
        ++g_cleanse_on_exit_runs;
    }
};

#endif // BITCOIN_SUPPORT_CLEANSE_H
