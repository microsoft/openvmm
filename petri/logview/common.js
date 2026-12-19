// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Common functions for the Petri Log Viewer.

/// Replace `__` with `::` in test names, undoing a transformation done by the
/// test runner.
function convertTestName(name) {
    return name.replace(/__/g, "::");
}

/// Base blob storage URL for the test results.
const baseUrl = "/openvmm/results";

const cross = "\u274C"; // Cross for failed tests
const check = "\u2705"; // Check for passed tests
const cross_unstable = "\u2A2F"; // Cross for unstable failed tests
const up_down = "\u21C5"; // Up-down arrows for filter button
const up = "\u2191"; // Up-down arrows for filter button
const down = "\u2193"; // Up-down arrows for filter button

/// Creates a node with the specified tag, attributes, and content.
function node(tag, attrs = {}, ...content) {
    const element = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
        if (key === 'class') {
            element.className = value;
        } else if (typeof value === 'object' && value.constructor === Object) {
            Object.assign(element[key], value);
        } else {
            element.setAttribute(key, value);
        }
    }
    element.append(...content);
    return element;
}

function sort_by_col(body_id, col, reverse) {
    const body_element = document.getElementById(body_id);
    const table_body_arr = Array.from(body_element.children);
    table_body_arr.sort(function(a, b) {
        if (reverse) {
            [a, b] = [b, a];
        }
        const a_str = a.children[col].textContent;
        const b_str = b.children[col].textContent;
        const a_num = Number(a_str);
        const b_num = Number(b_str);
        if (Number.isNaN(a_num) && Number.isNaN(b_num)) {
            return a_str.localeCompare(b_str);
        } else if (Number.isNaN(a_num)) {
            return 1;
        } else if (Number.isNaN(b_num)) {
            return -1;
        } else {
            return a_num - b_num;
        }
    });
    body_element.replaceChildren(...table_body_arr);
}

function filter_by_col(body_id, col, val) {
    const val_num = Number(val);
    const is_num = val.length > 0 && !Number.isNaN(val_num);

    for (run of document.getElementById(body_id).children) {
        let filters = [];
        const original_filters = run.getAttribute("data-filter");
        if (original_filters) {
            filters = original_filters.split(",");
        }

        const x_str = run.children[col].textContent.toLowerCase();
        var should_hide;
        if (is_num) {
            should_hide = x_str != val;
        } else {
            should_hide = !x_str.includes(val.toLowerCase());
        }

        if (should_hide) {
            if (!filters.includes(col)) {
                filters.push(col);
            }
        } else {
            filters = filters.filter((f) => f != col);
        }

        run.setAttribute("data-filter", filters.join());

        if (filters.length > 0) {
            run.style.display = "none";
        } else {
            run.style.display = "table-row";
        }
    } 
}

function add_sort_and_filter(body_id) {
    const col_headers = document.getElementById(body_id).parentElement.tHead.children[0].children;

    for (var i = 0; i < col_headers.length; i++) {
        col_headers[i].append(node("div", {"class": "sortbutton"},
            node("button", {"onclick": `sort_by_col('${body_id}',${i},false)`}, up),
            node("button", {"onclick": `sort_by_col('${body_id}',${i},true)`}, down)
        ));
        col_headers[i].append(node("br", {}));
        col_headers[i].append(node(
            "input",
            {
                "id": `filter_${body_id}_${i}`,
                "oninput": `filter_by_col('${body_id}',${i},this.value)`,
                "list": `opt_${body_id}_${i}`
            }
        ));
    }
}

function add_filter_options(body_id) {
    const body_element = document.getElementById(body_id);
    const col_headers = body_element.parentElement.tHead.children[0].children;
    const rows = Array.from(body_element.children);

    for (var i = 0; i < col_headers.length; i++) {
        const opt_obj = rows.reduce((v, row) => {
            const k = row.children[i].textContent;
            v[k] = (v[k] || 0) + 1;
            return v;
        }, {});
        const opt_arr = Object.keys(opt_obj).sort((a, b) => opt_obj[b] - opt_obj[a]);
        const opt_nodes = opt_arr.map((x) => node("option", {"value": x}));

        col_headers[i].append(node(
            "datalist",
            {"id": `opt_${body_id}_${i}`},
            ...opt_nodes
        ));
    }
}