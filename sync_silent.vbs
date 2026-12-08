Option Explicit
Dim fso, shell, scriptDir, appPy, pyHintFile, pyExe, extraArgs, i, cmd, exitCode
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
appPy = fso.BuildPath(scriptDir, "app.py")
pyHintFile = fso.BuildPath(fso.BuildPath(scriptDir, "archive"), "python_path.txt")
pyExe = ""
If fso.FileExists(pyHintFile) Then
    On Error Resume Next
    Dim ts
    Set ts = fso.OpenTextFile(pyHintFile, 1, False, -1)
    If Err.Number = 0 Then
        If Not ts.AtEndOfStream Then pyExe = Trim(ts.ReadLine())
        ts.Close
    End If
    Err.Clear
    On Error GoTo 0
    If pyExe <> "" And Not fso.FileExists(pyExe) Then pyExe = ""
End If
extraArgs = ""
For i = 0 To WScript.Arguments.Count - 1
    extraArgs = extraArgs & " " & WScript.Arguments(i)
Next
shell.CurrentDirectory = scriptDir
exitCode = 1
On Error Resume Next
If pyExe <> "" Then
    cmd = Chr(34) & pyExe & Chr(34) & " " & Chr(34) & appPy & Chr(34) & " --sync" & extraArgs
    exitCode = shell.Run(cmd, 0, True)
Else
    cmd = "pythonw.exe " & Chr(34) & appPy & Chr(34) & " --sync" & extraArgs
    exitCode = shell.Run(cmd, 0, True)
    If Err.Number <> 0 Then
        Err.Clear
        cmd = "python.exe " & Chr(34) & appPy & Chr(34) & " --sync" & extraArgs
        exitCode = shell.Run(cmd, 0, True)
    End If
End If
If Err.Number <> 0 Then exitCode = 1
WScript.Quit exitCode
