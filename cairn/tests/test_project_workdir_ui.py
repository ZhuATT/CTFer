from __future__ import annotations

import unittest
from pathlib import Path


class ProjectWorkdirUiTests(unittest.TestCase):
    def test_index_includes_workdir_form_and_detail_copy(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("Workdir (optional)", html)
        self.assertIn("Managed workspace", html)
        self.assertIn("newProject.workdir", html)
        self.assertIn("body.workdir", html)


class ProjectCategoryUiTests(unittest.TestCase):
    def test_index_includes_category_sidebar_and_grouped_sections(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("createCategory", html)
        self.assertIn("categories", html)
        self.assertIn("uncategorized", html)
        self.assertIn("groupedProjects", html)
        self.assertIn("selectedCategoryFilter", html)
        self.assertIn("directoryLabel", html)

    def test_index_includes_project_category_selectors(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("newProject.category_id", html)
        self.assertIn("updateProjectCategory", html)
        self.assertIn("All Categories", html)
        self.assertIn("Uncategorized", html)
        self.assertIn("No projects in this category", html)
        self.assertNotIn("bg-white/60 px-6 py-12 text-center text-sm text-slate-400", html)

    def test_index_includes_category_sidebar_translations(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("directoryLabel: '目录'", html)
        self.assertIn("createCategory: '创建目录'", html)
        self.assertIn("uncategorized: '未归类'", html)
        self.assertIn("noProjectsInCategory: '当前分类下没有项目'", html)


class ExecutionUiTests(unittest.TestCase):
    def test_index_includes_execution_output_visibility_helpers(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("executionShowsOutput", html)
        self.assertIn("executionOutputHiddenMessage", html)
        self.assertIn("executionHasAnyPreview", html)
        self.assertIn("executionStatusNote", html)
        self.assertIn("output_visibility", html)
        self.assertIn("No stdout/stderr captured.", html)
        self.assertIn("This phase does not expose stdout/stderr.", html)

    def test_index_includes_execution_toggle_logic(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("if (this.selectedExecutionId === record.id)", html)
        self.assertIn("this.closeExecution()", html)
        self.assertIn("this.selectedExecutionDetail = null;", html)
        self.assertIn("Loading execution detail...", html)


class ExecutionAccordionUiTests(unittest.TestCase):
    def test_index_includes_execution_accordion_helpers(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("executionIsExpanded(record)", html)
        self.assertIn("closeExecution()", html)
        self.assertIn("selectedExecutionId === record.id", html)
        self.assertIn("selectedExecutionDetail && selectedExecutionId === record.id", html)

    def test_index_removes_bottom_level_execution_detail_panel(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertNotIn('<template x-if="selectedExecutionDetail">', html)
        self.assertIn("executionIsExpanded(record)", html)


class ThemeToggleUiTests(unittest.TestCase):
    def test_index_includes_theme_toggle_controls(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("toggleTheme()", html)
        self.assertIn("Theme", html)
        self.assertIn("localPrefs.theme", html)

    def test_index_includes_dark_theme_bindings(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("theme-dark", html)
        self.assertIn("applyTheme()", html)
        self.assertIn("'light', 'dark'", html)


class LocaleToggleUiTests(unittest.TestCase):
    def test_index_includes_locale_toggle_controls(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("toggleLocale()", html)
        self.assertIn("localPrefs.locale", html)
        self.assertIn("'zh-CN', 'en'", html)
        self.assertIn("CN / EN", html)

    def test_index_defaults_to_chinese_and_has_translations(self) -> None:
        html = Path(__file__).resolve().parents[2].joinpath("cairn/src/cairn/server/static/index.html").read_text(encoding="utf-8")

        self.assertIn("locale: 'zh-CN'", html)
        self.assertIn("translations:", html)
        self.assertIn("新建项目", html)
        self.assertIn("暂无项目", html)
