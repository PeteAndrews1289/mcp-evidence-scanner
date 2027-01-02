"""The dangerous calls we know about. A call that is missing from here is a bug the scanner cannot see."""

SHELL, FILE, URL, CODE_EXEC, SQL = "shell-command", "file-path", "url-fetch", "code-exec", "sql-injection"

# Database cursor/connection methods whose first argument is the SQL text. These are a sink ONLY when
# that query string is itself tainted: the safe form passes input as a bound parameter
# (execute(sql, params)), which leaves the query a constant, so it is never flagged.
SQL_EXECUTE = {"execute", "executemany", "executescript"}

# Calls that run their argument as code, or rebuild live Python objects from it (which can run code
# via __reduce__ and the like). Each value is the argument that carries the danger, as (position, name).
# The SAFE siblings are deliberately absent: ast.literal_eval, yaml.safe_load, json.loads.
CODE_EXEC_FUNCTIONS = {
    "eval": [(0, "source")], "exec": [(0, "source")],
    "pickle.load": [(0, "file")], "pickle.loads": [(0, "data")],
    "cPickle.load": [(0, "file")], "cPickle.loads": [(0, "data")],
    "_pickle.load": [(0, "file")], "_pickle.loads": [(0, "data")],
    "dill.load": [(0, "file")], "dill.loads": [(0, "str")],
    "marshal.load": [(0, "file")], "marshal.loads": [(0, "bytes")],
    "yaml.unsafe_load": [(0, "stream")], "yaml.full_load": [(0, "stream")],
}
# yaml.load is unsafe only with an unsafe Loader (its default, historically). These loaders make it safe.
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader"}

ALWAYS_SHELL = {"os.system", "os.popen", "subprocess.getoutput", "asyncio.create_subprocess_shell"}
SHELL_IF_ASKED = {f"subprocess.{name}" for name in ("run", "call", "check_call", "check_output", "Popen")}

HTTP_LIBRARIES = {"requests", "httpx", "httpx2", "aiohttp"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head"}
HTTP_ANY_VERB = {"request", "stream"}  # request("GET", url)
HTTP_CLIENTS = {"Client", "AsyncClient", "Session", "ClientSession"}

# Methods of pathlib.Path, where the path is the object before the dot.
PATH_METHODS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink"}
# Other objects have methods with these names, so they only count when the object holds tool input.
PATH_METHODS_IF_INPUT = {"open", "mkdir", "rmdir", "touch", "iterdir", "glob", "rglob"}

# Functions that read, write, move or delete a file: {name: the arguments that are paths, as (position, name)}.
_FIRST = {
    "file": "open io.open codecs.open soundfile.read soundfile.write soundfile.SoundFile numpy.load numpy.save numpy.savez "
    "zipfile.ZipFile aiofiles.open",
    "path": "os.open os.remove os.unlink os.listdir os.scandir shutil.rmtree librosa.load",
    "filename": "gzip.open bz2.open lzma.open openpyxl.load_workbook cv2.imread cv2.imwrite fitz.open pymupdf.open "
    "openpyxl.Workbook.save xml.etree.ElementTree.parse",
    "name": "tarfile.open h5py.File",
    "fname": "numpy.loadtxt numpy.genfromtxt numpy.savetxt",
    "fp": "PIL.Image.open PIL.Image.Image.save nbformat.read",
    "database": "sqlite3.connect",
    "filepath_or_buffer": "pandas.read_csv pandas.read_table pandas.read_json",
    "io": "pandas.read_excel",
    "path_or_buf": "pandas.read_hdf",
    "docx": "docx.Document",
    "pptx": "pptx.Presentation",
    "path_or_stream": "docx.Document.save",
    "stream": "pypdf.PdfReader PyPDF2.PdfReader",
}
_FIRST_TWO = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move", "os.rename", "os.replace"}
FILE_FUNCTIONS = {name: [(0, keyword)] for keyword, names in _FIRST.items() for name in names.split()}
FILE_FUNCTIONS |= {name: [(0, "src"), (1, "dst")] for name in _FIRST_TWO}
FILE_FUNCTIONS["nbformat.write"] = [(1, "fp")]
FILE_FUNCTIONS["pandas.read_parquet"] = [(0, "path")]

# Making or listing a folder is too ordinary to mention unless tool input chooses the folder.
FOLDER_FUNCTIONS = {
    "os.makedirs": "name", "os.mkdir": "path", "os.rmdir": "path", "os.removedirs": "name",
    "glob.glob": "pathname", "glob.iglob": "pathname",
}
MAKES_FOLDER = {"os.makedirs", "os.mkdir"}

# Methods with names so specific that we do not need to know the object: {frame.to_csv(path): the name of the path}.
FILE_WRITERS = {"to_csv": "path_or_buf", "to_excel": "excel_writer", "to_parquet": "path", "savefig": "fname", "extractall": "path"}

# After `book = load_workbook(...)`, treat book.save(...) as openpyxl.Workbook.save(...).
CREATES = {
    "openpyxl.load_workbook": "openpyxl.Workbook",
    "openpyxl.Workbook": "openpyxl.Workbook",
    "PIL.Image.open": "PIL.Image.Image",
    "PIL.Image.new": "PIL.Image.Image",
    "docx.Document": "docx.Document",
} | {f"{library}.{client}": library for library in HTTP_LIBRARIES for client in HTTP_CLIENTS}

# These hold contents in memory. Opening one opens no file, whatever the contents say.
MEMORY_FILES = {"io.BytesIO", "io.StringIO"}

# These give back an open file. Reading from it later is not a second use of the path.
OPENS_FILE = {
    "open", "io.open", "codecs.open", "os.open", "gzip.open", "bz2.open", "lzma.open", "tarfile.open", "zipfile.ZipFile",
    "aiofiles.open",
}

# to_thread(function, x) runs function(x): {name: the position of the function}
RUNS_IN_THREAD = {"asyncio.to_thread": 0, "anyio.to_thread.run_sync": 0, "starlette.concurrency.run_in_threadpool": 0}

NEVER_RETURNS = {"sys.exit", "os._exit"}
