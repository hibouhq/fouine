using System;
using System.Diagnostics;
using System.IO;
using Microsoft.AspNetCore.Mvc;

namespace Demo.Controllers
{
    [ApiController]
    public class UserController
    {
        [HttpGet]
        public string UnsafeQuery([FromQuery] string userId, SqlConnection conn)
        {
            string sql = "SELECT * FROM users WHERE id = '" + userId + "'";
            // ruleid: H-CS-001
            var cmd = new SqlCommand(sql, conn);
            return cmd.ToString();
        }

        [HttpGet]
        public string SafeQuery([FromQuery] string userId, SqlConnection conn)
        {
            int parsed = int.Parse(userId);
            string sql = "SELECT * FROM users WHERE id = " + parsed;
            // ok: H-CS-001
            var cmd = new SqlCommand(sql, conn);
            return cmd.ToString();
        }

        [HttpGet]
        public void UnsafeShell([FromQuery] string host)
        {
            // ruleid: H-CS-002
            Process.Start("sh", "-c ping " + host);
        }

        [HttpGet]
        public string UnsafeRead([FromQuery] string fileName)
        {
            // ruleid: H-CS-003
            return File.ReadAllText("/var/data/" + fileName);
        }

        [HttpGet]
        public string SafeRead([FromQuery] string fileName)
        {
            string clean = Path.GetFileName(fileName);
            // ok: H-CS-003
            return File.ReadAllText("/var/data/" + clean);
        }
    }
}
