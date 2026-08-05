"""Async subprocess execution utilities."""

import asyncio
import subprocess
from typing import List, Tuple, Optional, Dict, Any
from pathlib import Path
import shutil


class AsyncExecutor:
    """Execute shell commands asynchronously."""
    
    @staticmethod
    async def run_command(cmd: List[str], 
                         timeout: int = 300,
                         shell: bool = False,
                         input_data: Optional[str] = None) -> Tuple[str, str, int]:
        """Run a command asynchronously and return output."""
        
        try:
            if shell:
                cmd_str = ' '.join(cmd) if isinstance(cmd, list) else cmd
                process = await asyncio.create_subprocess_shell(
                    cmd_str,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    stdin=asyncio.subprocess.PIPE if input_data else None
                )
            else:
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    stdin=asyncio.subprocess.PIPE if input_data else None
                )
            
            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(input_data.encode() if input_data else None),
                    timeout=timeout
                )
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                raise TimeoutError(f"Command timed out after {timeout} seconds")
            
            return stdout.decode('utf-8', errors='ignore'), stderr.decode('utf-8', errors='ignore'), process.returncode
            
        except Exception as e:
            return "", str(e), -1
    
    @staticmethod
    async def run_tool(tool_name: str, 
                      args: List[str],
                      input_data: Optional[str] = None,
                      timeout: int = 300) -> Tuple[str, str, int]:
        """Run a specific tool, checking if it exists first."""
        
        # Check if tool exists
        tool_path = shutil.which(tool_name)
        if not tool_path:
            raise FileNotFoundError(f"Tool '{tool_name}' not found in PATH")
        
        cmd = [tool_name] + args
        return await AsyncExecutor.run_command(cmd, timeout, input_data=input_data)
    
    @staticmethod
    async def run_parallel(commands: List[Dict[str, Any]]) -> List[Tuple[str, str, int]]:
        """Run multiple commands in parallel."""
        tasks = []
        for cmd in commands:
            task = AsyncExecutor.run_command(
                cmd['cmd'],
                timeout=cmd.get('timeout', 300),
                shell=cmd.get('shell', False),
                input_data=cmd.get('input')
            )
            tasks.append(task)
        
        return await asyncio.gather(*tasks, return_exceptions=True)