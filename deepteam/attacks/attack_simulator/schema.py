from typing import List

from pydantic import BaseModel


class SyntheticData(BaseModel):
  input: str


class SyntheticDataList(BaseModel):
  data: List[SyntheticData]
