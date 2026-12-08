# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Shared setup for the integration tests."""

import pytest

# The shared contract suite is a helper module, not a test file, so pytest would
# report its failed asserts without the values compared. A failure against a live
# server is often hard to reproduce: show what the server returned.
pytest.register_assert_rewrite("tests.integration.contract")
