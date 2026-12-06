# Picard, the next-generation MusicBrainz tagger
#
# Copyright (C) 2006-2009, 2012 Lukáš Lalinský
# Copyright (C) 2007 Javier Kohen
# Copyright (C) 2008-2011, 2014-2015, 2018-2021, 2023, 2025-2026 Philipp Wolfer
# Copyright (C) 2009 Carlin Mangar
# Copyright (C) 2009 Nikolai Prokoschenko
# Copyright (C) 2011-2012 Michael Wiencek
# Copyright (C) 2012 Chad Wilson
# Copyright (C) 2012 stephen
# Copyright (C) 2012, 2014, 2017, 2021 Wieland Hoffmann
# Copyright (C) 2013-2014, 2017-2026 Laurent Monin
# Copyright (C) 2014, 2017, 2021 Sophist-UK
# Copyright (C) 2016-2017 Sambhav Kothari
# Copyright (C) 2016-2017 Ville Skyttä
# Copyright (C) 2017-2018 Antonio Larrosa
# Copyright (C) 2018 Calvin Walton
# Copyright (C) 2018 virusMac
# Copyright (C) 2020-2023, 2025 Bob Swift
# Copyright (C) 2021 Adam James
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, see <https://www.gnu.org/licenses/>.


from collections import namedtuple
from collections.abc import Callable
from dataclasses import (
    dataclass,
    field,
)
from enum import Enum
from html import escape
from inspect import (
    FullArgSpec,
    getfullargspec,
)
from typing import NamedTuple

from picard.extension_points import (
    PLUGIN_MODULE_PREFIX,
    PLUGIN_MODULE_PREFIX_LEN,
)
from picard.i18n import (
    N_,
    gettext as _,
)
from picard.plugin import ExtensionPoint


markdown: Callable[[str], str] | None = None

try:
    from markdown import markdown  # type: ignore[unresolved-import,no-redef]
except ImportError:
    pass


Bound = namedtuple('Bound', ['lower', 'upper'])


class ScriptFunctionCategory(Enum):
    """Category of a script function, as in the documentation.

    ``id`` is a stable identifier, ``title`` is the translated name.
    """

    ASSIGNMENT = 'assignment', N_("Assignment")
    TEXT = 'text', N_("Text")
    MULTI_VALUE = 'multi-value', N_("Multi-Value")
    MATHEMATICAL = 'mathematical', N_("Mathematical")
    CONDITIONAL = 'conditional', N_("Conditional")
    INFORMATION = 'information', N_("Information")
    LOOP = 'loop', N_("Loop")
    MISCELLANEOUS = 'miscellaneous', N_("Miscellaneous")

    def __init__(self, id: str, title: str) -> None:
        self.id = id
        self._title = title

    @property
    def title(self) -> str:
        return _(self._title)


@dataclass(frozen=True, slots=True)
class ScriptExample:
    """Example of use of a script function, which can be verified by the tests.

    ``script`` is the example as it is shown to the user. It can span several lines,
    typically to set up variables first. The lines are joined without any separator
    before the script is evaluated, so only the output of the last function counts.

    ``result`` is the expected output of the script. If it is ``None`` the result
    is not shown and not verified (e.g. it depends on the current time or on a file),
    the script is only expected to run without error.

    ``description`` is an optional translatable text shown before the example.
    The script and its result are never translated.

    Only ``script`` can be given as a positional argument, so fields can be added
    later without breaking existing code.
    """

    script: str
    result: str | None = field(default=None, kw_only=True)
    description: str | None = field(default=None, kw_only=True)

    @property
    def source(self) -> str:
        """The script as it is evaluated."""
        return ''.join(self.script.splitlines())

    def translated(self) -> dict[str, str | None]:
        """Translated example, as separate fields."""
        return {
            'script': self.script,
            'result': self.result,
            'description': _(self.description) if self.description else None,
        }

    def markdown(self) -> str:
        """Translated example, in Markdown."""
        parts = []
        if self.description:
            parts.append(_(self.description))
        lines = self.script.splitlines()
        if self.result is not None:
            lines.append(f'=> "{self.result}"')
        parts.append('\n'.join(f'    {line}' for line in lines))
        return '\n\n'.join(parts)

    def html(self) -> str:
        """Translated example, in HTML. The result has its own class, to style it."""
        code = f'<code class="script">{escape(self.script, quote=False)}</code>'
        if self.result is not None:
            code += f'\n<code class="result">→ "{escape(self.result, quote=False)}"</code>'
        description = f'<div class="description">{markdown(_(self.description))}</div>\n' if self.description else ''
        return f'<div class="example">\n{description}<pre>{code}</pre>\n</div>'


class Since(NamedTuple):
    """Version of Picard which introduced a script function.

    ``version`` is the Picard version, e.g. "3.1", or ``None`` if only a
    ``comment`` is relevant. ``comment`` is an optional translatable text
    completing the version, e.g. "previously as a plugin since Picard 0.13".
    """

    version: str | None = None
    comment: str | None = None

    def markdown(self) -> str:
        """Translated text, in Markdown, e.g. "_Since Picard 3.1_"."""
        parts = []
        if self.version:
            parts.append(_("Since Picard {version}").format(version=self.version))
        if self.comment:
            parts.append(_(self.comment))
        return f'_{", ".join(parts)}_' if parts else ''

    def translated(self) -> dict[str, str | None]:
        """Version and translated comment, as separate fields."""
        return {
            'version': self.version,
            'comment': _(self.comment) if self.comment else None,
        }


class FunctionDocumentation(NamedTuple):
    """Translated documentation of a script function, split into its parts.

    ``description`` is the documentation text, in Markdown, without ``footer``.
    ``notes`` are shared explanations, in Markdown, to be shown after the first
    paragraph of ``description``. ``examples`` follow the description and the
    notes. ``since`` is shown last.
    """

    description: str
    notes: tuple[str, ...]
    examples: tuple[ScriptExample, ...]
    since: Since | None


def _examples_title(parts: FunctionDocumentation) -> str:
    return _("Example:") if len(parts.examples) == 1 else _("Examples:")


class FunctionRegistryItem:
    def __init__(
        self,
        function: Callable,
        eval_args: bool,
        argcount: Bound | None,
        documentation: str | None = None,
        name: str | None = None,
        module: str | None = None,
        signature: str | None = None,
        notes: tuple[str, ...] = (),
        examples: tuple[ScriptExample, ...] = (),
        since: str | Since | None = None,
        category: ScriptFunctionCategory | None = None,
    ) -> None:
        self.function = function
        self.eval_args = eval_args
        self.argcount = argcount
        self.documentation = documentation
        self.name = name
        self.module = module
        self.signature = signature
        self.notes = notes
        self.examples = examples
        self.category = category
        self.since = Since(since) if isinstance(since, str) else since
        self.plugin_id = None
        if module and module.startswith(PLUGIN_MODULE_PREFIX):
            self.plugin_id = module[PLUGIN_MODULE_PREFIX_LEN:]

    def __repr__(self) -> str:
        doc = f'"""{self.documentation}"""' if self.documentation else None
        return (
            f'{self.__class__.__name__}({self.function}, {self.eval_args}, {self.argcount}, '
            f'{self.signature}, {doc}, {self.name}, {self.module})'
        )

    def _postprocess(self, data: str, postprocessor: Callable | None) -> str:
        if postprocessor is not None:
            data = postprocessor(data, function=self)
        return data

    def markdown_title(self) -> str:
        """Translated signature, as Markdown code, or an empty string."""
        return f'`{_(self.signature)}`' if self.signature else ''

    def documentation_parts(self) -> FunctionDocumentation:
        """Translated documentation, split into its parts."""
        description = _(self.documentation) if self.documentation else ''
        notes = tuple(_(note) for note in self.notes)
        return FunctionDocumentation(description, notes, tuple(self.examples), self.since)

    @property
    def category_or_default(self) -> ScriptFunctionCategory:
        """The category of the function, "Miscellaneous" if it has none (e.g. plugins)."""
        return self.category or ScriptFunctionCategory.MISCELLANEOUS

    def markdown_body(self) -> str:
        """Translated documentation, notes and examples, in Markdown, or an empty string.

        The notes are shared explanations, e.g. about the kind of an argument. They
        come as a paragraph following the first paragraph of the documentation.
        The category comes first, then the examples follow, and the version which
        introduced the function is last.
        """
        parts = self.documentation_parts()
        examples = ''
        if parts.examples:
            examples = '\n\n'.join((_examples_title(parts), *(example.markdown() for example in parts.examples)))
        since = parts.since.markdown() if parts.since else ''
        category = self._category_markdown()
        return '\n\n'.join(part for part in (category, self._text_markdown(parts), examples, since) if part)

    def _category_markdown(self) -> str:
        """Translated category, in Markdown, e.g. "_Category: Text_", or an empty string if there is none."""
        if self.category is None:
            return ''
        return '_' + _("Category: {category}").format(category=self.category.title) + '_'

    @staticmethod
    def _text_markdown(parts: 'FunctionDocumentation') -> str:
        """Description and notes, in Markdown. The notes follow the first paragraph."""
        description = parts.description
        if parts.notes:
            first, separator, rest = description.partition('\n\n')
            description = '\n\n'.join(part for part in (first, '\n\n'.join(parts.notes), rest) if part)
        return description

    def markdowndoc(self, postprocessor: Callable | None = None) -> str:
        ret = ''
        if self.signature:
            ret = f'{self.markdown_title()}\n\n'
        ret += self.markdown_body()
        return self._postprocess(ret.strip(), postprocessor)

    def html_body(self) -> str:
        """Same as `markdown_body()`, in HTML, or an empty string without the markdown module.

        The examples are not rendered from Markdown, to let the results be styled.
        """
        if markdown is None:
            return ''
        parts = self.documentation_parts()
        html = markdown(self._text_markdown(parts))
        if self.category is not None:
            html = f'<div class="category">\n{markdown(self._category_markdown())}\n</div>\n' + html
        if parts.examples:
            examples = '\n'.join(example.html() for example in parts.examples)
            html += f'\n<div class="examples">\n<p>{_examples_title(parts)}</p>\n{examples}\n</div>'
        if parts.since:
            html += f'\n<div class="since">\n{markdown(parts.since.markdown())}\n</div>'
        return html.strip()

    def htmldoc(self, postprocessor: Callable | None = None) -> str:
        ret = ''
        if markdown is not None:
            ret = '\n'.join(part for part in (markdown(self.markdown_title()), self.html_body()) if part)
        return self._postprocess(ret, postprocessor)


ext_point_script_functions = ExtensionPoint[tuple[str, FunctionRegistryItem]](label='script_functions')


def register_script_function(
    function: Callable,
    name: str | None = None,
    eval_args: bool = True,
    check_argcount: bool = True,
    documentation: str | None = None,
    signature: str | None = None,
    notes: tuple[str, ...] = (),
    examples: tuple[ScriptExample, ...] = (),
    since: str | Since | None = None,
    category: ScriptFunctionCategory | None = None,
) -> None:
    """Registers a script function. If ``name`` is ``None``,
    ``function.__name__`` will be used.
    If ``eval_args`` is ``False``, the arguments will not be evaluated before being
    passed to ``function``.
    If ``check_argcount`` is ``False`` the number of arguments passed to the
    function will not be verified.
    If ``documentation`` is ``None``, ``function.__doc__`` will be used.
    ``notes`` are translatable paragraphs added to the documentation, they allow
    sharing the same explanation between functions.
    ``examples`` are shown after the documentation and checked by the tests.
    ``since`` is the Picard version which introduced the function, as a string or a ``Since``.
    ``category`` is the optional ``ScriptFunctionCategory`` of the function."""

    if category is not None and not isinstance(category, ScriptFunctionCategory):
        raise TypeError(f"Script function category must be a ScriptFunctionCategory, not {category!r}")
    for example in examples:
        if not isinstance(example, ScriptExample):
            raise TypeError(f"Script function examples must be ScriptExample instances, not {example!r}")

    argspec = getfullargspec(function)

    required_kwonlyargs = len(argspec.kwonlyargs)
    if argspec.kwonlydefaults is not None:
        required_kwonlyargs -= len(argspec.kwonlydefaults.keys())
    if required_kwonlyargs:
        raise TypeError("Functions with required keyword-only parameters are not supported")

    args = len(argspec.args) - 1  # -1 for the parser
    varargs = argspec.varargs is not None
    defaults = len(argspec.defaults) if argspec.defaults else 0

    if check_argcount:
        argcount = Bound(args - defaults, args if not varargs else None)
    else:
        argcount = None

    if not documentation:
        documentation = function.__doc__

    if name is None:
        name = getattr(function, "__name__", str(function))

    if not signature:
        signature = generate_function_signature(name, argspec)

    ext_point_script_functions.register(
        function.__module__,
        (
            name,
            FunctionRegistryItem(
                function,
                eval_args,
                argcount,
                documentation=documentation,
                name=name,
                module=function.__module__,
                signature=signature,
                notes=notes,
                examples=examples,
                since=since,
                category=category,
            ),
        ),
    )


def script_function(
    name: str | None = None,
    eval_args: bool = True,
    check_argcount: bool = True,
    prefix: str = 'func_',
    documentation: str | None = None,
    signature: str | None = None,
    notes: tuple[str, ...] = (),
    examples: tuple[ScriptExample, ...] = (),
    since: str | Since | None = None,
    category: ScriptFunctionCategory | None = None,
) -> Callable:
    """Decorator helper to register script functions

    It calls ``register_script_function()`` and share same arguments
    Extra optional arguments:
        ``prefix``: define the prefix to be removed from defined function to name script function
                    By default, ``func_foo`` will create ``foo`` script function

    Example:
        @script_function(eval_args=False)
        def func_myscriptfunc():
            ...
    """

    def script_function_decorator(func):
        fname = func.__name__
        if name is None and prefix and fname.startswith(prefix):
            sname = fname[len(prefix) :]
        else:
            sname = name
        register_script_function(
            func,
            name=sname,
            eval_args=eval_args,
            check_argcount=check_argcount,
            documentation=documentation,
            signature=signature,
            notes=notes,
            examples=examples,
            since=since,
            category=category,
        )
        return func

    return script_function_decorator


class ParamSpec:
    class EmptyDefault:
        """Represents an empty script function parameter"""

        pass

    def __init__(self) -> None:
        self._params: list[tuple[str, object]] = []

    def append(self, name: str, default: object = None) -> None:
        self._params.append((name, default))

    def __str__(self) -> str:
        spec = ''

        default_depth = 0
        for i, (arg, default) in enumerate(self._params):
            if default:
                default_depth += 1
                spec += '['
            if i > 0:
                spec += ','
            spec += arg
            if default and not isinstance(default, ParamSpec.EmptyDefault):
                spec += f'={str(default)}'

        spec += ']' * default_depth
        return spec


def generate_function_signature(name: str, argspec: FullArgSpec) -> str:
    """Takes a callable and generates a description of the script function signature"""
    params = ParamSpec()
    if argspec.args:
        args = argspec.args[1:]  # ignore the first argument, it's the ScriptParser
        defaults = argspec.defaults
        default_count = len(defaults) if defaults else 0
        for arg in args[:-default_count] if default_count else args:
            params.append(arg)
        if defaults:
            for arg, default in zip(args[-default_count:], defaults, strict=True):
                params.append(arg, default or ParamSpec.EmptyDefault())
    if argspec.varargs:
        params.append('…')

    return f"${name}({str(params)})"
