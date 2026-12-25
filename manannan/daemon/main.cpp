//
// Manannan - distributed DNS backend
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//
#include <dagda/agree/durable_store.h>
#include <dagda/domain/domain_id.h>

#include <memory>
#include <utility>

#include "manannan/daemon/node.h"

int main(int argc, char** argv) {
  manannan::daemon::NodePorts ports;
  ports.serials_store = [](manannan::daemon::SerialsStoreParts parts) -> std::shared_ptr<dannan::agree::AcceptorStore> {
    return std::make_shared<dagda::agree::DurableStore>(
        dagda::agree::DurableStore::Parts{parts.files, std::move(parts.directory), std::move(parts.key), dagda::domain::domain_v1, std::move(parts.space),
                                          std::move(parts.disk), std::move(parts.completions), std::move(parts.logger), parts.suite});
  };
  return manannan::daemon::run_node(argc, argv, std::move(ports));
}
