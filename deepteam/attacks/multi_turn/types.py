from typing import Any, Callable, Coroutine, List, Optional

from deepteam.test_case.test_case import RTTurn

CallbackType = Callable[[str, Optional[List[RTTurn]]], RTTurn]
AsyncCallbackType = Callable[[str, Optional[List[RTTurn]]], Coroutine[Any, Any, RTTurn]]
