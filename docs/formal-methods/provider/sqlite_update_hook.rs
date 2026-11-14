// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

impl SqliteVaultWalletStore {
    /// Observe actual SQLite row inserts in a staging copy used by crash tests.
    #[doc(hidden)]
    pub fn install_lifecycle_test_insert_hook(
        &self,
        mut observe: impl FnMut(&str) + Send + 'static,
    ) -> Result<()> {
        self.lock()?
            .update_hook(Some(move |action, _database: &str, table: &str, _rowid| {
                if action == rusqlite::hooks::Action::SQLITE_INSERT {
                    observe(table);
                }
            }))
            .map_err(|_| storage_error())
    }
}
