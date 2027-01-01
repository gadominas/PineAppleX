#!/usr/bin/env python
"""Add branches to the Modules menu of the Pineapple dashboard (Python 2.7).

  menu_patch.py install            change the dashboard files
  menu_patch.py remove             restore the files of the firmware
  menu_patch.py set MODULE PATH    put a module in a branch, for example Audit/Web
  menu_patch.py unset MODULE       put a module back at the top level
  menu_patch.py list               show the branch of each module

The branch is the optional "category" field in the module.info file of a module.
The firmware keeps the original dashboard files in /rom, so 'remove' is always possible.
"""
import codecs
import json
import os
import shutil
import sys
from collections import OrderedDict

ROOT = "/pineapple"
ORIGINAL = "/rom/pineapple"

TEMPLATE = b"""
        <script type="text/ng-template" id="menu-branch.html">
            <a href="" ng-click="toggleBranch(branch)">{{ branch.name }} <span class="caret" ng-style="{transform: isOpen(branch) ? '' : 'rotate(-90deg)'}"></span></a>
            <ul class="nav" style="padding-left: 15px" ng-show="isOpen(branch)">
                <li ng-repeat="branch in branch.branches" ng-include="'menu-branch.html'"></li>
                <li ng-class="getClass(userModule.name)" ng-repeat="userModule in branch.modules" module="{{ userModule.name }}"><a href="#!/modules/{{ userModule.name }}"><img class="module-icon" ng-src="{{ userModule.icon }}" ng-if="userModule.icon != null"/> {{ userModule.title }}</a></li>
            </ul>
        </script>"""

CONTROLLER = b"""
        // Branches of the Modules menu, from the "category" field of module.info.
        $scope.menu = {branches: [], modules: []};
        var openBranches = {};

        function buildMenu(modules) {
            var root = {path: "", branches: [], modules: []};
            modules.forEach(function(module) {
                var node = root;
                (module.category || "").split("/").forEach(function(part) {
                    var name = part.trim();
                    if (!name) return;
                    var next = node.branches.filter(function(b) { return b.name === name; })[0];
                    if (!next) {
                        next = {name: name, path: node.path + "/" + name, branches: [], modules: []};
                        node.branches.push(next);
                        node.branches.sort(function(a, b) { return a.name.localeCompare(b.name); });
                    }
                    node = next;
                });
                node.modules.push(module);
            });
            return root;
        }

        function hasActive(branch) {
            return branch.modules.some(function(m) { return m.name === $routeParams.moduleName; }) ||
                branch.branches.some(hasActive);
        }

        // A branch is open if it contains the current page, until the user selects differently.
        $scope.isOpen = function(branch) {
            var selected = openBranches[branch.path];
            return selected === undefined ? hasActive(branch) : selected;
        };

        $scope.toggleBranch = function(branch) {
            openBranches[branch.path] = !$scope.isOpen(branch);
        };
"""

NAV = b'role="navigation" ng-controller="NavigationController">'
REPEAT = b'ng-repeat="userModule in userModules"'
ITEM = b'<li ng-class="getClass(userModule.name)" ' + REPEAT
SELECTED = b"$scope.selectedIndex = -1;\n"
LOADED = b"$scope.userModules = data.modules.userModules;\n"
SCRIPT = b'src="js/controllers.js"'
SYSTEM = b"            if (isset($moduleInfo->system)) {\n"

# {file: [(text in the firmware, new text)]}
CHANGES = {
    "index.html": [
        (NAV, NAV + TEMPLATE),
        (ITEM, b'<li ng-repeat="branch in menu.branches" ng-include="\'menu-branch.html\'"></li>\n'
               b"                        " + ITEM.replace(b"in userModules", b"in menu.modules")),
        # A new address prevents the use of an old copy from the browser cache.
        (SCRIPT, b'src="js/controllers.js?menu=1"')],
    "js/controllers.js": [
        (SELECTED, SELECTED + CONTROLLER),
        (LOADED, LOADED + b"                    $scope.menu = buildMenu($scope.userModules);\n")],
    "api/Modules.php": [
        (SYSTEM, b"            if (isset($moduleInfo->category) && is_string($moduleInfo->category)) {\n"
                 b"                $module['category'] = $moduleInfo->category;\n"
                 b"            }\n\n" + SYSTEM)],
}


def read(path):
    with open(path, "rb") as source:
        return source.read()


def write(path, data):
    """Replace a file in one step, so that the dashboard never reads a part of it."""
    with open(path + ".new", "wb") as target:
        target.write(data)
    shutil.copymode(path, path + ".new")
    os.rename(path + ".new", path)


def patched(name, data):
    for old, new in CHANGES[name]:
        if data.count(old) != 1:
            raise SystemExit("%s is not the file of firmware 2.7.0. Nothing was changed." % name)
        data = data.replace(old, new)
    return data


def install(root=ROOT, original=ORIGINAL):
    results = {}
    for name in CHANGES:
        source, current = read(os.path.join(original, name)), read(os.path.join(root, name))
        results[name] = patched(name, source)
        if current not in (source, results[name]):
            raise SystemExit("%s has other changes. Nothing was changed." % name)
    # The page needs the other two files, so it is the last one.
    for name in ("api/Modules.php", "js/controllers.js", "index.html"):
        write(os.path.join(root, name), results[name])


def remove(root=ROOT, original=ORIGINAL):
    for name in ("index.html", "js/controllers.js", "api/Modules.php"):
        source, current = read(os.path.join(original, name)), read(os.path.join(root, name))
        if current not in (source, patched(name, source)):
            raise SystemExit("%s has other changes. It was not restored." % name)
        write(os.path.join(root, name), source)


def load_info(module, root=ROOT):
    path = os.path.join(root, "modules", module, "module.info")
    if not os.path.isfile(path):
        raise SystemExit("The module %s is not installed." % module)
    text = codecs.utf_8_decode(read(path), "strict", True)[0]
    return path, json.loads(text, object_pairs_hook=OrderedDict)


def set_category(module, category, root=ROOT):
    path, info = load_info(module, root)
    if "system" in info:
        raise SystemExit("%s is a system module. It is not in the Modules menu." % module)
    parts = [part.strip() for part in category.split("/") if part.strip()]
    info.pop("category", None)
    if parts:
        info["category"] = "/".join(parts)
    text = json.dumps(info, indent=4, separators=(",", ": ")) + "\n"
    write(path, text if isinstance(text, bytes) else text.encode("ascii"))


def categories(root=ROOT):
    found = []
    for module in sorted(os.listdir(os.path.join(root, "modules")), key=lambda name: name.lower()):
        if os.path.isfile(os.path.join(root, "modules", module, "module.info")):
            try:
                info = load_info(module, root)[1]
            except ValueError:
                continue
            if "system" not in info and "cliOnly" not in info:
                found.append((module, str(info.get("category", "-"))))
    return found


def main(arguments):
    if arguments == ["install"]:
        install()
    elif arguments == ["remove"]:
        remove()
    elif len(arguments) == 3 and arguments[0] == "set":
        set_category(arguments[1], arguments[2])
    elif len(arguments) == 2 and arguments[0] == "unset":
        set_category(arguments[1], "")
    elif arguments == ["list"]:
        for module, category in categories():
            sys.stdout.write("%-20s %s\n" % (module, category))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
