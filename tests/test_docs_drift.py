# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU Affero General Public License as published by the Free Software Foundation, either version 3
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along with this program.
# If not, see <https://www.gnu.org/licenses/>.
"""The two generated references keep up with the code.

docs/configuration.md ("Every setting") must list every setting the settings models read, and no
setting they no longer read. docs/architecture/route-map.md must list every route the portal can
register, with its methods, and no route that is gone. A change that adds, renames or removes a
setting or a route updates the matching row in the same change.
"""

import re
from pathlib import Path

from starlette.routing import Mount

from carlos_patient_portal import config
from tests.test_module_gate import every_route_app

DOCS = Path(__file__).resolve().parents[1] / "docs"
SETTING_ROW = re.compile(r"^\| `(PATIENT_PORTAL_[A-Z0-9_]+)` \|", re.MULTILINE)
ROUTE_ROW = re.compile(r"^\| ([A-Z]+(?:, [A-Z]+)*) \| `([^`]+)` \|", re.MULTILINE)
SETTING_MODELS = (config.Settings, config.OutboxSettings, config.MigrationDatabaseSettings)


def test_every_setting_is_listed_and_no_listed_setting_is_gone():
    text = (DOCS / "configuration.md").read_text(encoding="utf-8")
    listed = set(SETTING_ROW.findall(text.split("\n## Every setting\n", 1)[1]))
    read = {
        (model.model_config.get("env_prefix", "") + name).upper()
        for model in SETTING_MODELS
        for name in model.model_fields
    }

    assert sorted(read - listed) == [], "add these settings to docs/configuration.md"
    assert sorted(listed - read) == [], "docs/configuration.md lists settings that no longer exist"


def test_every_route_is_listed_and_no_listed_route_is_gone():
    text = (DOCS / "architecture" / "route-map.md").read_text(encoding="utf-8")
    listed = {(path, methods) for methods, path in ROUTE_ROW.findall(text)}
    registered = {
        (
            route.path,
            "GET"
            if isinstance(route, Mount)
            else ", ".join(sorted(route.methods - {"HEAD"}) or ["GET"]),
        )
        for route in every_route_app().router.routes
    }

    assert sorted(registered - listed) == [], "add these routes to docs/architecture/route-map.md"
    assert sorted(listed - registered) == [], "the route map lists routes that no longer exist"
