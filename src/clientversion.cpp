// Copyright (c) 2012-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <bitcoin-build-info.h> // IWYU pragma: keep

#include <clientversion.h>

#include <tinyformat.h>
#include <util/string.h>

#include <string>
#include <vector>

using util::Join;

/**
 * Name of client reported in the 'version' message. Report the same name
 * for both menhird and menhir-qt, to make it harder for attackers to
 * target servers or GUI users specifically.
 */
const std::string UA_NAME("Menhir");


static std::string FormatVersion(int nVersion)
{
    return strprintf("%d.%d.%d", nVersion / 10000, (nVersion / 100) % 100, nVersion % 100);
}

std::string FormatFullVersion()
{
    return "v" MENHIR_VERSION_STRING " (based on Bitcoin Core v" CLIENT_VERSION_STRING ")";
}

// bitcoin-build-info.h is generated from git by src/CMakeLists.txt: it defines BUILD_GIT_COMMIT, or nothing when the
// build has no git information (a release tarball). The commit goes to -version and to debug.log, never to the wire.
std::string_view BuildCommit()
{
#ifdef BUILD_GIT_COMMIT
    return BUILD_GIT_COMMIT;
#else
    return {};
#endif
}

std::string FormatBuild(std::string_view commit)
{
    if (commit.empty()) return {};
    return "Build: " + std::string{commit};
}

std::string FormatBuildLine()
{
    const std::string build{FormatBuild(BuildCommit())};
    return build.empty() ? std::string{} : build + "\n";
}

/**
 * Format the subversion field according to BIP 14 spec (https://github.com/bitcoin/bips/blob/master/bip-0014.mediawiki)
 */
std::string FormatSubVersion(const std::string& name, int nClientVersion, const std::vector<std::string>& comments)
{
    std::string comments_str;
    if (!comments.empty()) comments_str = strprintf("(%s)", Join(comments, "; "));
    return strprintf("/%s:%s%s/", name, FormatVersion(nClientVersion), comments_str);
}
