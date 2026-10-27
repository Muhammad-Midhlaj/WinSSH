<#
    The local test accounts of PROTOCOL.md 20.1 item 2: wraptest-user (standard user) and
    wraptest-admin (member of Administrators), both with SeBatchLogonRight so that wrapd can log
    them on with S4U for run_as "user:<name>" (16.3). Dot-sourced by test/Invoke-HostSuite.ps1
    and by the VM provisioning of test/vm.ps1 (which runs it inside the guest). Needs an
    administrator.
#>

$WrapTestUser = 'wraptest-user'
$WrapTestAdmin = 'wraptest-admin'

if (-not ('WrapTest.Lsa' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
namespace WrapTest {
    public static class Lsa {
        [StructLayout(LayoutKind.Sequential)] struct LSA_UNICODE_STRING { public ushort Length, MaximumLength; public IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)] struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory, ObjectName; public int Attributes; public IntPtr SecurityDescriptor, SecurityQualityOfService; }
        [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref LSA_OBJECT_ATTRIBUTES attrs, int access, out IntPtr handle);
        [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, LSA_UNICODE_STRING[] rights, int count);
        [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
        [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
        // POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES
        public static void AddRight(string account, string right) {
            SecurityIdentifier sid = (SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));
            byte[] b = new byte[sid.BinaryLength]; sid.GetBinaryForm(b, 0);
            LSA_OBJECT_ATTRIBUTES a = new LSA_OBJECT_ATTRIBUTES(); IntPtr h;
            uint st = LsaOpenPolicy(IntPtr.Zero, ref a, 0x10 | 0x800, out h);
            if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
            try {
                LSA_UNICODE_STRING[] r = new LSA_UNICODE_STRING[1];
                r[0].Buffer = Marshal.StringToHGlobalUni(right);
                r[0].Length = (ushort)(right.Length * 2); r[0].MaximumLength = (ushort)(right.Length * 2 + 2);
                try {
                    st = LsaAddAccountRights(h, b, r, 1);
                    if (st != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(st));
                } finally { Marshal.FreeHGlobal(r[0].Buffer); }
            } finally { LsaClose(h); }
        }
    }
}
'@
}

function New-WrapTestAccount {
    <#
        Creates the account (unless it exists) with a random password nobody needs (the service
        uses S4U), adds it to Administrators with -Administrator, and grants SeBatchLogonRight.
        Returns $true when it created the account.
    #>
    param([Parameter(Mandatory)][string]$Name, [switch]$Administrator)
    $created = $false
    if (-not (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue)) {
        $pw = ConvertTo-SecureString ('Wr@p-' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        $null = New-LocalUser -Name $Name -Password $pw -PasswordNeverExpires -AccountNeverExpires -Description 'WRAP test account'
        $created = $true
    }
    if ($Administrator) {
        $admins = (Get-LocalGroup -SID 'S-1-5-32-544').Name
        if (-not (Get-LocalGroupMember -Group $admins | Where-Object { $_.Name -like "*\$Name" })) {
            Add-LocalGroupMember -Group $admins -Member $Name
        }
    }
    [WrapTest.Lsa]::AddRight($Name, 'SeBatchLogonRight')
    return $created
}
